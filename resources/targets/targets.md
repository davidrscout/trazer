# TARGETS — Authorized Target Registry (Hunt Mode)

> **Purpose**: Phase 0 of `trazer`. When a prompt does not specify a target, Hunt Mode selects only from explicitly authorized entries in this registry (`target_hunt.py`). Targets outside this registry require explicit written authorization before any active command is run.
> **States**: `ACTIVO` (in progress) · `COLA` (authorized & queued) · `QUEMADO` (exhausted; returns to queue only when scope/version changes).
> **Field `probe`**: host or `host:port` checked by `target_hunt.py` (DNS + TCP). Leave empty (`—`) if surface confirmation is required first.
> **Legal notice**: Only add hosts, labs, CTFs, or bug bounty targets for which you hold **explicit written authorization**.

| Target | Clase técnica | probe | Estado | Última corrida | Autorización/fuente | Notas |
|---|---|---|---|---|---|---|
| lab-web-example.invalid | web/app (lab) | — | COLA | — | Own local lab (ROE in engagement.db) | Example template entry — replace with your authorized lab or scoped engagement target |
| 192.0.2.10 | Linux/AD (lab) | — | COLA | — | Own isolated lab (RFC 5737 TEST-NET-1) | Example infrastructure lab entry |

## Maintenance
- `target_hunt.py` is read-only. State transitions (`COLA` → `ACTIVO` → `QUEMADO`) are recorded by the operator when opening/closing an engagement.
- Add only explicitly authorized targets with documented Rules of Engagement (ROE).
