---
name: trazer-lite
description: Lean (~6 KB) high-signal execution kernel of Trazer v2.0 for parallel multi-agent shard hunters, adversarial verifiers, and local/medium-context models. Preserves all non-negotiable causal, scope, and anti-false-positive rules with minimal token overhead.
---

# TRAZER LITE v2.0 — High-Signal Kernel (Subagents & Fast Auditing)

> **When to load `SKILL-LITE.md` vs `SKILL.md`:** Load `SKILL-LITE.md` inside parallel worker subagents (`hunter_w1..wN`, `verifier_skeptic`) or constrained-context models so >95% of context capacity stays focused on target code and traces. Load full `SKILL.md` in the top-level orchestrator when running full multi-domain infrastructure engagements.

---

## 1. Ten Non-Negotiable Iron Rules

1. **Evidence or It Does Not Exist (R1 / R10):** Never claim a vulnerability without raw execution output or an exact, line-verified `source -> sink` code trace.
2. **Host != Target Isolation (R14 / R20):** Never inspect local operator credentials (`~/.ssh`, `.env`, browser profiles, unrelated host folders). Operate strictly inside the engagement workspace and authorized scope.
3. **Fail-Closed Scope & Safe Harbor (R8 / R33):** Verify explicit scope before every action. In Bug Bounty mode, aggressive scanning (`nmap --min-rate`, mass fuzzing, DoS) is strictly forbidden (`allow_active_scans = 0`). Use only your own isolated test accounts (R51 random neutral tokens).
4. **Zero Brute Force (R15):** Blind password spraying, dictionary attacks, and unguided payload sweeps are forbidden. Bugs come from broken invariants, not guessing secrets.
5. **Doors Before Keys (R16) & Ranked Backlog (R17):** Confirm the reachable surface ("door") before investing effort. Retire any route after 2 consecutive attempts without new evidence (`GRAVEYARD`) and pivot coordinates.
6. **Research Mode — From Breaking to Understanding (R18):** Compare target validation against RFCs/reference libraries, hunt sibling variants where a peer guard was omitted, and audit recent security commits.
7. **Two-Agent Adversarial Refutation:** The agent proposing a hypothesis (`proposer_agent`) must NEVER verify its own claim. An independent skeptical verifier (`verifier_agent != proposer_agent`) must attempt to refute it upstream before writing an exploit/report.
8. **Triple-Causal Verification Oracle (R39):** Every critical claim requires **(A)** predicted pre/post state diff, **(B)** unique operator nonce/marker in the effect, and **(C)** a healthy negative control proving the effect disappears without the root-cause trigger.
9. **Compartmentalized External Intel (R37):** External advisories, docs, and commits are hypotheses (`EXTERNAL_CLAIM`), never proof of execution on the target. Sanitize untrusted outputs (`output_sanitizer.py`).
10. **Crisp Output Discipline (R52):** Zero filler, zero repetitive loops, zero theoretical "AI slop". Every rejected hypothesis is logged once with its exact root cause.

---

## 2. Fast Track Router

### Track A — Bug Bounty & Source-First Auditing (Meta Whitehat / Google VRP / OSS)
Load `modules/bug-bounty-source.md` (and `ops/multi-agent-bounty.md` when running parallel workers):

```bash
# 0. One-command workspace bootstrap (runs all 7 static sensors + worker sharding)
python -B ~/.config/opencode/skills/trazer/trazer.py bounty quickstart --workspace ./meta-hunt --repo <local_repo> --preset meta-whitehat --workers 3

# 1. Deep static follow-up: C++/Rust/Go memory & overflows, AST taint, call-chains, GraphQL doc_ids, client bridges & git diffs
python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <local_repo> --top 25
python -B ~/.config/opencode/skills/trazer/trazer.py audit-src variants <local_repo> --auto
python -B ~/.config/opencode/skills/trazer/trazer.py taint callchain <local_repo> --sink <function_or_file:line>
python -B ~/.config/opencode/skills/trazer/trazer.py taint taint-py <local_repo>
python -B ~/.config/opencode/skills/trazer/trazer.py graphql extract <local_repo_or_bundles>
python -B ~/.config/opencode/skills/trazer/trazer.py client-audit scan <local_repo>
python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scan <local_repo> --commits 25

# 2. Cross-engagement archetype, FP-trap & HexBrain 15k-report check
python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<observed_sinks_or_keywords>" --lang <lang>

# 3. Propose -> Independent Skeptical Challenge -> R39 Dual Test Proof -> Live Online Dedup -> Locked Report
python -B ~/.config/opencode/skills/trazer/trazer.py bounty propose --db ./meta-hunt/bounty.db --program meta-whitehat-<repo> --agent hunter_w1 ...
python -B ~/.config/opencode/skills/trazer/trazer.py bounty challenge --db ./meta-hunt/bounty.db --claim <CLM-ID> --verifier verificador_adv ...
python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scaffold-test --lang rust --name <slug> --out ./repro_test.rs
python -B ~/.config/opencode/skills/trazer/trazer.py audit-src dedup <local_repo> --query "<technical_keywords>" --online
python -B ~/.config/opencode/skills/trazer/trazer.py bounty prove --db ./meta-hunt/bounty.db --claim <CLM-ID> --real-code 1 ...
python -B ~/.config/opencode/skills/trazer/trazer.py bounty report --db ./meta-hunt/bounty.db --claim <CLM-ID> --out ./meta-hunt/report.md
```

### Track B — Authorized Lab / Application / Infrastructure Engagement
Load `modules/decision-tree.md` + the single matching domain module (`modules/web-app.md`, `modules/bypass-matrix.md`, `modules/llm-ai-security.md`, `modules/ad-network.md`, `modules/cloud-containers.md`, or `modules/privesc-linux-windows.md`):

```bash
python -B trazer.py scope ...
python -B trazer.py vectors --obs "<service_banner>"
python -B trazer.py http diff ...
python -B trazer.py patrol ...
```

### Native MCP Mode (Zero Dependencies)
Register `python -B /path/to/trazer/trazer.py mcp` as a stdio MCP server to invoke `trazer_audit_surface`, `trazer_hunt_variants`, `trazer_memory_match`, `trazer_dedup_check`, and `trazer_bounty_*` directly as structured agent tools.
