# Phase 12B.3 — bounded receipt messaging reference

Qualified baseline dd8f36a19819cac7272ead14566e297d46e2b817: all 20 visible hosted workflows passed, foundation run 49303289831 (Python 3.12 and 3.13), comparative run 49303289898. This batch remains on the separate intelligence branch.

Project each committed receipt's declared dependencies into typed sender-to-recipient messages, bound to task identity, both receipts, sender status/product, deterministic order and previous message digest. The terminal monitor consumes the recorded prefix, including cancellation. Each message is evidence of a recorded dependency, not permission to invoke a role. The reference has at most 18 messages; a complete normal or veto route has 17. Verify the checkpoint using the portability reference and compare complete canonical transcripts. An in-memory accept_message function checks a caller's entire accepted prefix and accepts only the next exact message, rejecting duplicates, changed sender/recipient/type, rehashed content and cross-task substitutions. The prefix is not durable and does not advance the supervisor.

Operator demonstration using an existing verified portable fabricated checkpoint:

    python -m quantedge.intelligence_messaging project /tmp/qe-fixture-export.json --sha256 <exported-digest>
    python -m quantedge.intelligence_messaging verify /tmp/qe-fixture-export.json /tmp/qe-messages.json --sha256 <exported-digest>

The project output can be saved to a fresh transcript file. Six regression methods cover all 44 scenario prefixes, message delivery ordering, cancellation monitor dependencies, negative cases and frozen authority. These are deterministic reference messages, not a live transport, authenticated agent identity, distributed queue, real agent invocation or financial evaluation. No tool handles, arbitrary payloads or model calls. No production, holdout, research or order authority. Local tests deferred; hosted qualification pending.
