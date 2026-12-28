# GhostWatch Production Architecture Notes

- **Target gating:** Require explicit allowlists and RoE/staging flags before non-local HTTP calls.
- **Rate control:** Centralize per-target token buckets, honor `Retry-After` with jitter, and trip circuit breakers on repeated `429`/5xx responses.
- **Secret handling:** Inject auth headers from short-lived secret stores; scrub tokens and raw credentials before writing JSONL or uploading artifacts.
- **Evidence integrity:** Version probe packs, adapter builds, and taxonomy IDs per run; separate raw substring matches from context-verified findings.
