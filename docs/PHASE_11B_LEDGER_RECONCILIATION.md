# Phase 11B — offline ledger reconciliation candidate

Main baseline 172bad4de8af5d67ce9c818595ba016174fe3eb2: ten reported push workflows passed. Historical custody run 49112097001 (artifact 16675422148) verified original archive bytes, report/ledger consistency and 118 original attempts; enumerated 32 adjacent workflow attempts. Adjacent historical revision classification remains incomplete. Prior 31 matched log executions contain 706 explicit evaluation executions, 246 economic, 19 report fingerprints; effective independent trials unknown.

Original archives are reported to expire 2027-01-01. Preserve exact archives outside GitHub before expiry using existing custody export and offline verification. Do not publish raw local research ledgers or keys.

The new offline comparator accepts explicit closed standalone unsigned historical registry copies only (1–64 files, existing per-file size/row bounds). It invokes the existing read-only structural verifier and compares source byte hashes before and after review. It collapses byte-identical copies for inventory purposes and records matching or divergent campaign identities across distinct files, retaining outcome, budget and trial digests. Ledger attempt occurrences are not distinct executions: copied or diverging ledgers can overlap. It never calculates an independent statistical trial count, merges ledgers, changes source state or authorizes work. Signed research queue databases are a separate schema and are not accepted by this comparator. The tool does not scan arbitrary directories, verify external authenticity or establish a complete historical record.

On a trusted offline machine, stop writers and use explicit closed copies of existing historical experiment registries. Do not create new experiments to populate missing history. Example (replace paths with actual retained copies):

    PYTHONPATH=. python deployment/ledger_reconciliation.py --output "$HOME/ledger-reconciliation.json" /path/to/closed/experiment.sqlite3

Use a fresh output file. Review the report privately before sharing; it omits source paths and raw trial payloads but includes campaign and ledger fingerprints. If no historical local ledgers exist, record that as an operator declaration rather than infer zero missing attempts. Independent reviewer verification, historical revision review, durable custody and security disposition remain open. Hosted fixture regression results pending. No admission, holdout release or promotion.
