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
    ttl = _int(record["ttl"], 0, TTL_MAX)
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
    return name.endswith("." + zone)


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

    def reject(stage, reason):
        result["stage"] = stage
        result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
        result["reason"] = reason
        return result

    if not isinstance(cache, dict):
        _fail()
    try:
        if not isinstance(query, dict) or not isinstance(response, dict):
            _fail()
        if set(query) != {"qname", "qtype", "qid", "port", "zone"}:
            _fail()
        if set(response) != {"qid", "port", "qname", "qtype", "answers", "additional"}:
            _fail()
        _name(query["qname"])
        _name(query["zone"])
        _int(query["qid"], 0, 0xFFFF)
        _int(query["port"], 1024, 65535)
        if query["qtype"] not in TYPES:
            _fail()
        if not isinstance(response["qname"], str) or not isinstance(response["qtype"], str):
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

    # The echoed question must match byte for byte: lowercasing a response
    # question destroys the 0x20 case pattern and is not the same question.
    if response["qname"] != query["qname"] or response["qtype"] != query["qtype"]:
        return reject("question", "question")

    if response["qid"] != query["qid"]:
        return reject("integrity", "qid")
    if response["port"] != query["port"]:
        return reject("integrity", "port")

    for record in records:
        if not bailiwick_ok(query["zone"], record["name"]):
            return reject("answers", "bailiwick")
    for record in records:
        if record["type"] not in (query["qtype"], "cname"):
            return reject("answers", "rtype")

    pending = {}
    for record in records:
        key = (record["name"].lower(), record["type"])
        pending[key] = {
            "ttl": min(record["ttl"], TTL_CAP),
            "data": record["data"],
            "zone": query["zone"],
        }

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    cache.update(pending)
    result["state"] = "accepted"
    result["reason"] = ""
    result["cached"] = len(pending)
    return result