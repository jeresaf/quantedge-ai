# Phase 12C.4 — fixed-fixture capability enforcement

Baseline 6c7f2836713e08b60a15641176cc7e443ab22834 passed all 20 visible hosted workflows. This batch adds a separate finite role/action, dependency, status and output value contract. Every specialist invocation checks its input receipt identities and prior output references; every result is checked against a reviewed exact value vocabulary before hashing or persistence. Skips must have null products, vetoes cannot become accepted, types must match exactly (including bool versus int), and extra fields are denied. The monitor can summarize only a terminal fixture prefix. Existing valid outputs and receipt hashes are intentionally unchanged.

Six regression methods exercise all valid role products, extra fields/authority, wrong actions, forged dependencies, invalid numeric types, veto changes and a patched faulty adapter that must abort a unified transaction. Hosted qualification pending, local tests deferred to the agreed checkpoint.

This is a finite fabricated-fixture contract, not a general-purpose model schema or sandbox. Trusted Python code is not isolated by these checks; no untrusted plugins, model providers or executable tools are accepted. No real market data, holdout access, economic evaluation, orders, research or production admission. Independent security and physical-host requirements remain open.
