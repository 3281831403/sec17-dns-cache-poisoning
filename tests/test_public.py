"""Public smoke tests for resolver cache admission."""

from __future__ import annotations

import pytest

from dnspoison import (
    ANSWER_MAX,
    STAGES,
    TTL_CAP,
    TTL_MAX,
    TYPES,
    accept_response,
    bailiwick_ok,
    compile_response,
    make_query,
    new_cache,
    parameters,
)

QUERY = make_query("WWW.example.com", "a", 0x1234, 53000, "example.com")


def rec(name="WWW.example.com", rtype="a", ttl=300, data="192.0.2.10"):
    return {"name": name, "type": rtype, "ttl": ttl, "data": data}


def response(**overrides):
    body = compile_response(QUERY, [rec()])
    body.update(overrides)
    return body


def test_parameters_and_bailiwick() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["types"] == list(TYPES) == ["a", "aaaa", "cname"]
    assert parameters()["ttl_max"] == TTL_MAX == 86400
    assert parameters()["ttl_cap"] == TTL_CAP == 3600
    assert parameters()["answer_max"] == ANSWER_MAX == 8
    assert bailiwick_ok("example.com", "example.com")
    assert bailiwick_ok("example.com", "www.example.com")
    assert bailiwick_ok("example.com", "a.b.example.com")
    assert not bailiwick_ok("example.com", "evilexample.com")
    assert not bailiwick_ok("example.com", "example.com.evil")
    assert not bailiwick_ok("example.com", "org")
    with pytest.raises(ValueError):
        bailiwick_ok("example.com", "")


def test_question_case_pattern() -> None:
    query = make_query("WwW.Example.com", "a", 7, 53000, "example.com")
    exact = compile_response(query, [rec(name="WwW.Example.com")])
    assert accept_response(new_cache(), query, exact)["state"] == "accepted"
    lowered = compile_response(query, [rec(name="www.example.com")], qname="www.example.com")
    verdict = accept_response(new_cache(), query, lowered)
    assert (verdict["stage"], verdict["reason"]) == ("question", "question")
    wrong_type = compile_response(query, [rec(name="WwW.Example.com", rtype="aaaa", data="2001:db8::1")], qtype="aaaa")
    assert accept_response(new_cache(), query, wrong_type)["reason"] == "question"


def test_transaction_tuple() -> None:
    cache = new_cache()
    assert accept_response(cache, QUERY, response())["state"] == "accepted"
    wrong_id = accept_response(new_cache(), QUERY, response(qid=0x4321))
    assert (wrong_id["stage"], wrong_id["reason"]) == ("integrity", "qid")
    wrong_port = accept_response(new_cache(), QUERY, response(port=53001))
    assert (wrong_port["stage"], wrong_port["reason"]) == ("integrity", "port")
    assert wrong_id["stages"] == list(STAGES[:3])


def test_answers_and_additional() -> None:
    good = compile_response(QUERY, [rec(), rec(name="a.example.com", data="192.0.2.11")])
    assert accept_response(new_cache(), QUERY, good)["state"] == "accepted"
    outside = compile_response(QUERY, [rec(name="www.example.com.evil")])
    assert (accept_response(new_cache(), QUERY, outside)["stage"], accept_response(new_cache(), QUERY, outside)["reason"]) == ("answers", "bailiwick")
    trailing = compile_response(QUERY, [rec(name="evilexample.com")])
    assert accept_response(new_cache(), QUERY, trailing)["reason"] == "bailiwick"
    poison = rec(name="bank.example.net", data="203.0.113.9")
    with_extra = compile_response(QUERY, [rec()], additional=[poison])
    cache = new_cache()
    verdict = accept_response(cache, QUERY, with_extra)
    assert verdict["state"] == "accepted" and verdict["cached"] == 1
    assert ("bank.example.net", "a") not in cache
    wrong_type = compile_response(QUERY, [rec(rtype="aaaa", data="2001:db8::1")])
    assert accept_response(new_cache(), QUERY, wrong_type)["reason"] == "rtype"


def test_ttl_and_cache_keys() -> None:
    cache = new_cache()
    long_lived = compile_response(QUERY, [rec(ttl=7200)])
    accept_response(cache, QUERY, long_lived)
    assert cache[("www.example.com", "a")]["ttl"] == TTL_CAP
    with pytest.raises(ValueError):
        compile_response(QUERY, [rec(ttl=-1)])
    with pytest.raises(ValueError):
        compile_response(QUERY, [rec(ttl=TTL_MAX + 1)])
    other = make_query("www.example.com", "a", 9, 53000, "example.com")
    accept_response(cache, other, compile_response(other, [rec(name="www.example.com", data="192.0.2.99")]))
    assert len(cache) == 1
    snapshot = dict(cache)
    bad = compile_response(QUERY, [rec(name="bank.example.net")])
    verdict = accept_response(cache, QUERY, bad)
    assert verdict["reason"] == "bailiwick"
    assert cache == snapshot