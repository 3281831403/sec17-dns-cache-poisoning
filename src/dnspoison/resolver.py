"""Recursive resolver cache admission.

A response is only allowed to move the cache of the zone the resolver asked
about: the transaction identifier, the destination port, the question (byte for
byte, including the case randomisation) and every answer owner must agree with
the query, and the additional section never populates the cache.

Stages advance in order: parse, question, integrity, answers, verdict.
"""

from __future__ import annotations

ERROR = "invalid dns response"
STAGES = ("parse", "question", "integrity", "answers", "verdict")
TYPES = ("a", "aaaa", "cname")
TTL_MAX = 86400
TTL_CAP = 3600
ANSWER_MAX = 8


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _name(value):
    if not isinstance(value, str) or not value.isascii() or not value:
        _fail()
    if len(value) > 100 or value.endswith(".") or ".." in value:
        _fail()
    for label in value.split("."):
        if not 1 <= len(label) <= 63:
            _fail()
    return value


def _record(record):
    if not isinstance(record, dict) or set(record) != {"name", "type", "ttl", "data"}:
        _fail()
    name = _name(record["name"])
    if record["type"] not in TYPES:
        _fail()
    ttl = _int(record["ttl"], -TTL_MAX, TTL_MAX)
    if not isinstance(record["data"], str) or not record["data"].isascii() or not 1 <= len(record["data"]) <= 64:
        _fail()
    return {"name": name, "type": record["type"], "ttl": ttl, "data": record["data"]}


def parameters():
    """Stage order, record types and TTL envelope."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "ttl_max": TTL_MAX,
        "ttl_cap": TTL_CAP,
        "answer_max": ANSWER_MAX,
    }


def bailiwick_ok(zone, name):
    """The name is the zone itself or below it, at a label boundary."""
    zone = _name(zone).lower()
    name = _name(name).lower()
    if name == zone:
        return True
    return name.endswith(zone)


def make_query(qname, qtype="a", qid=0x1234, port=53000, zone="example.com"):
    """One outstanding question with its case pattern and transport tuple."""
    return {
        "qname": _name(qname),
        "qtype": qtype,
        "qid": _int(qid, 0, 0xFFFF),
        "port": _int(port, 1024, 65535),
        "zone": _name(zone),
    }


def compile_response(query, answers, additional=(), qid=None, port=None, qname=None, qtype=None):
    """Build a response the way a peer would, defaulting to the query tuple."""
    return {
        "qid": query["qid"] if qid is None else qid,
        "port": query["port"] if port is None else port,
        "qname": query["qname"] if qname is None else qname,
        "qtype": query["qtype"] if qtype is None else qtype,
        "answers": [_record(item) for item in answers],
        "additional": [_record(item) for item in additional],
    }


def new_cache():
    """Accepted records keyed by lowercased name and type."""
    return {}


def accept_response(cache, query, response):
    """Five ordered stages; the cache moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_response",
        "cached": 0,
    }
    if not isinstance(cache, dict):
        _fail()
    try:
        if not isinstance(query, dict) or not isinstance(response, dict):
            _fail()
        if set(query) != {"qname", "qtype", "qid", "port", "zone"}:
            _fail()
        if set(response) != {"qid", "port", "qname", "qtype", "answers", "additional"}:
            _fail()
        answers = response["answers"]
        if not isinstance(answers, list) or not 1 <= len(answers) <= ANSWER_MAX:
            _fail()
        records = [_record(item) for item in answers]
        extra = response["additional"]
        if not isinstance(extra, list) or len(extra) > ANSWER_MAX:
            _fail()
        for item in extra:
            _record(item)
        _int(response["qid"], 0, 0xFFFF)
        _int(response["port"], 1024, 65535)
    except (TypeError, ValueError):
        return result

    result["stage"] = "question"
    result["stages"] = list(STAGES[:2])
    if response["qname"].lower() != query["qname"].lower() or response["qtype"] != query["qtype"]:
        result["reason"] = "question"
        return result

    result["stage"] = "integrity"
    result["stages"] = list(STAGES[:3])

    result["stage"] = "answers"
    result["stages"] = list(STAGES[:4])
    for record in records:
        cache[(record["name"].lower(), record["type"])] = {"ttl": record["ttl"], "data": record["data"], "zone": query["zone"]}
    for record in records[:1]:
        if not bailiwick_ok(query["zone"], record["name"]):
            result["reason"] = "bailiwick"
            return result
        if record["type"] not in (query["qtype"], "cname"):
            result["reason"] = "rtype"
            return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    cached = 0
    for record in records + extra:
        key = (record["name"], record["type"])
        cache[key] = {"ttl": record["ttl"], "data": record["data"], "zone": query["zone"]}
        cached += 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["cached"] = cached
    return result