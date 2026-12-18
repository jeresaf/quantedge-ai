"""Explicit rotation-only signed audit schema; no raw credentials or payloads."""
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g

PHASES = ("GENESIS", "INTENT", "ACTIVATE")
require = b.require


def digest(binding):
    return b.sha(b.canonical(g.binding(binding)))


def event(attempt, phase, generation, binding_sha256, clock):
    require(type(attempt) is int and 1 <= attempt <= o.MAX_RECORDS, "audit sequence")
    require(type(generation) is int and 1 <= generation <= (o.MAX_RECORDS + 1) // 2, "rotation generation")
    require(phase in PHASES and g.pin(binding_sha256) and binding_sha256 != o.ZERO and g.integer(clock),
            "rotation event fields")
    expected = 1 if phase == "GENESIS" and generation == 1 else (
        2 * generation - 2 if phase == "INTENT" and generation >= 2 else
        2 * generation - 1 if phase == "ACTIVATE" and generation >= 2 else 0)
    require(attempt == expected, "rotation event sequence")
    body = {"attempt": attempt, "phase": phase, "generation": generation,
            "binding_sha256": binding_sha256, "clock": clock}
    return dict(body, event_id=b.sha(b.canonical(body))[:32])


def validate(e):
    require(type(e) is dict and set(e) == {"attempt", "phase", "generation", "binding_sha256", "clock", "event_id"},
            "rotation event schema")
    require(b.canonical(e) == b.canonical(event(e["attempt"], e["phase"], e["generation"],
                                                e["binding_sha256"], e["clock"])), "rotation event mismatch")
    return e


def history(events):
    """Validate the entire ordered history and link intent to last activation."""
    require(type(events) is list and 0 < len(events) <= o.MAX_RECORDS, "rotation history")
    old = None
    intent = None
    previous_clock = 0
    for seq, e in enumerate(events, 1):
        validate(e)
        require(e["attempt"] == seq and e["clock"] >= previous_clock, "sequence or clock regression")
        previous_clock = e["clock"]
        if seq == 1:
            require(e["phase"] == "GENESIS", "missing genesis")
            old = e
        elif seq % 2 == 0:
            require(e["phase"] == "INTENT" and e["generation"] == old["generation"] + 1 and
                    e["binding_sha256"] == old["binding_sha256"], "intent not bound to retired generation")
            intent = e
        else:
            require(e["phase"] == "ACTIVATE" and intent is not None and e["generation"] == intent["generation"] and
                    e["binding_sha256"] != old["binding_sha256"], "activation replay or missing intent")
            old = e
    return events[-1]
