"""Public interface for the sec17-dns-cache-poisoning exercise."""

from .resolver import (
    ANSWER_MAX,
    ERROR,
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

__all__ = [
    "ERROR",
    "STAGES",
    "TYPES",
    "TTL_MAX",
    "TTL_CAP",
    "ANSWER_MAX",
    "parameters",
    "bailiwick_ok",
    "make_query",
    "compile_response",
    "new_cache",
    "accept_response",
]