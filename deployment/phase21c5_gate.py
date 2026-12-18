"""C3 credential journal bound to C4 signed rotation-only checkpoints.

Trusted single producer, independent service keys. No remote mutation is
inferred from an audit marker. All fixture access holds gate then audit lock.
"""
from contextlib import contextmanager, ExitStack
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_audit as a
from deployment import phase21c5_events as e

require = b.require


class AuditGate(g.Gate):
    def __init__(self, root, audit_root, distinct, trust_pin):
        super().__init__(root)
        require(g.pin(trust_pin), "external trust pin required")
        self.audit_root = audit_root
        self.distinct = distinct
        self.trust_pin = trust_pin
        self.producer = a.Producer(audit_root, distinct, rotation=True)

    def audit_lock(self, shared=False):
        return o.locked(self.producer.dir / "lock", shared)

    def trust(self):
        raw, _ = a.trust(self.audit_root)
        require(b.sha(raw) == self.trust_pin, "rotation trust pin mismatch")

    def checkpoint(self):
        """Called with audit lock held. Verify signed full chains and pin."""
        self.trust()
        j = self.producer.state()
        require(j["pending"] is None, "pending signed audit operation")
        logs, cp = a.snapshot(self.audit_root, self.distinct, rotation=True)
        a.verify_checkpoint(self.audit_root, cp, logs)
        require(cp["sha256"] == j["pin"], "signed checkpoint pin mismatch")
        events = o.events(logs[o.SINKS[0]])
        require(events == o.events(logs[o.SINKS[1]]), "signed histories diverge")
        tail = e.history(events) if events else None
        return cp, tail, events[-2] if len(events) >= 2 else None

    def event_for(self, state, phase):
        gen = state["generation"] if phase == "GENESIS" else state["generation"] + 1
        binding = state["replacement"] if phase == "ACTIVATE" else state["active"]
        serial = 1 if phase == "GENESIS" else 2 * gen - (1 if phase == "ACTIVATE" else 2)
        return e.event(serial, phase, gen, e.digest(binding), state["last_tick"])

    def exact(self, tail, phase, gen, value):
        require(tail is not None and tail["phase"] == phase and tail["generation"] == gen and
                tail["binding_sha256"] == e.digest(value), "audit not bound to credential state")

    def active_history(self, s, tail):
        self.exact(tail, "GENESIS" if s["generation"] == 1 else "ACTIVATE", s["generation"], s["active"])

    def intent_history(self, s, tail):
        self.exact(tail, "INTENT", s["generation"] + 1, s["active"])

    def publish_exact(self, event, predecessor, crash="none"):
        """Reconcile precisely the expected event, not any pending operation.

        Gate and audit locks are held by caller. Never roll back either chain.
        """
        self.trust()
        state = self.producer.state()
        if state["pending"] is not None:
            require(b.canonical(state["pending"]) == b.canonical(event), "unrecognized pending audit event")
            self.producer._recover(crash)
        else:
            cp, tail, prior = self.checkpoint()
            if tail == event:
                predecessor(prior)
                return cp
            predecessor(tail)
            require(cp["count"] + 1 == event["attempt"], "unexpected audit sequence")
            self.producer.save(cp["sha256"], event)
            self.producer._recover(crash)
        cp, tail, prior = self.checkpoint()
        require(tail == event, "audit commit mismatch")
        predecessor(prior)
        return cp

    def genesis(self):
        with self.lock(), self.audit_lock():
            s = self.read()
            require(s["phase"] == "ACTIVE" and s["generation"] == 1, "not genesis")
            ev = self.event_for(s, "GENESIS")
            def empty(tail):
                require(tail is None, "nonempty genesis")
            return self.publish_exact(ev, empty)

    @contextmanager
    def admission(self, expected=None):
        with ExitStack() as stack:
            active = None
            try:
                stack.enter_context(self.lock(shared=True))
                s = self.read()
                now = g.clock()
                require(s["phase"] == "ACTIVE" and now >= s["last_tick"] and g.fresh(s["active"], now),
                        "credential state unavailable")
                require(expected is None or b.canonical(expected) == b.canonical(s["active"]), "installed binding mismatch")
                stack.enter_context(self.audit_lock(shared=True))
                _, tail, _ = self.checkpoint()
                self.active_history(s, tail)
                # Time can pass during RPC checks. Recheck before admitting.
                require(g.fresh(s["active"], g.clock()), "binding expired during audit check")
                active = s["active"]
            except a.ERRORS:
                pass
            yield active

    def begin_due(self, renew_before, crash="none"):
        require(g.integer(renew_before) and renew_before <= 86400, "invalid fixture window")
        with self.lock(), self.audit_lock():
            s = self.read()
            now = g.clock()
            require(s["phase"] == "ACTIVE" and now >= s["last_tick"] and g.fresh(s["active"], now), "not current")
            _, tail, _ = self.checkpoint()
            self.active_history(s, tail)
            if min(s["active"][k] for k in g.DEADLINES) - now > renew_before:
                return False
            locked = dict(s, phase="LOCKED", last_tick=now)
            self.write(locked)
            if crash == "after-lock":
                import os
                os._exit(97)
            self._intent(locked, crash)
            return True

    def _intent(self, s, crash):
        require(s["phase"] == "LOCKED", "not locked")
        return self.publish_exact(self.event_for(s, "INTENT"), lambda t: self.active_history(s, t), crash)

    def recover_intent(self, crash="none"):
        with self.lock(), self.audit_lock():
            return self._intent(self.read(), crash)

    def issue(self, replacement):
        p = g.planned(replacement)
        with self.lock(), self.audit_lock():
            s = self.read()
            now = g.clock()
            require(s["phase"] == "LOCKED" and now >= s["last_tick"], "issue stage")
            _, tail, _ = self.checkpoint()
            self.intent_history(s, tail)
            require(all(p[k] != s["active"][k] for k in p), "old credential reused")
            self.write(dict(s, phase="ISSUED", planned=p, last_tick=now))

    def mark_revoked(self):
        with self.lock(), self.audit_lock():
            s = self.read()
            now = g.clock()
            require(s["phase"] == "ISSUED" and now >= s["last_tick"], "revocation order")
            _, tail, _ = self.checkpoint()
            self.intent_history(s, tail)
            self.write(dict(s, phase="REVOKED", last_tick=now))

    def validate(self, replacement):
        new = g.binding(replacement)
        with self.lock(), self.audit_lock():
            s = self.read()
            now = g.clock()
            require(s["phase"] == "REVOKED" and now >= s["last_tick"] and g.fresh(new, now), "replacement not ready")
            _, tail, _ = self.checkpoint()
            self.intent_history(s, tail)
            require(all(new[k] == s["planned"][k] for k in s["planned"]) and
                    new["crl_digest"] != s["active"]["crl_digest"], "replacement mismatch")
            self.write(dict(s, phase="VALIDATED", replacement=new, last_tick=now))

    def activate(self, install, crash="none"):
        with self.lock(), self.audit_lock():
            s = self.read()
            now = g.clock()
            require(s["phase"] == "VALIDATED" and now >= s["last_tick"] and g.fresh(s["replacement"], now), "activation not ready")
            ev = self.event_for(s, "ACTIVATE")
            self.publish_exact(ev, lambda t: self.intent_history(s, t), crash)
            if crash == "after-commit":
                import os
                os._exit(97)
            require(g.fresh(s["replacement"], g.clock()), "replacement expired before installation")
            install(s["replacement"])
            if crash == "after-install":
                import os
                os._exit(97)
            _, tail, _ = self.checkpoint()
            require(tail == ev and g.fresh(s["replacement"], g.clock()), "audit unavailable after installation")
            self.write({"phase":"ACTIVE", "generation":s["generation"] + 1, "last_tick":g.clock(),
                        "active":s["replacement"], "planned":None,"replacement":None})
