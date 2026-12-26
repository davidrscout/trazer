---
name: trazer-lite
description: Lean (~6 KB) universal execution kernel of Trazer v2.3 for parallel multi-agent shard hunters, adversarial verifiers, and local/medium-context models. Adapts automatically to any target (own projects, local codebases, labs, or restricted external scopes) from the initial prompt with minimal token overhead.
---

# TRAZER LITE v2.3 — Universal High-Signal Kernel (Subagents & Fast Auditing)

> **When to load `SKILL-LITE.md` vs `SKILL.md`:** Load `SKILL-LITE.md` inside parallel worker subagents (`hunter_w1..wN`, `verifier_skeptic`) or constrained-context models so >95% of context capacity stays focused on target code and traces. Load full `SKILL.md` in the top-level orchestrator when running full multi-domain infrastructure engagements.

---

## 1. Ten Non-Negotiable Iron Rules

1. **Evidence or It Does Not Exist (R1 / R10):** Never claim a vulnerability without raw execution output or an exact, line-verified `source -> sink` code trace.
2. **Host != Target Isolation (R14 / R20):** Never inspect local operator credentials (`~/.ssh`, `.env`, browser profiles, unrelated host folders). Operate strictly inside the engagement workspace and authorized target.
3. **Automatic Prompt-Driven Posture (R8 / R33):** Adapt posture directly from the operator's initial prompt without extra boilerplate:
   - **`standard` (default — own project / local repo / personal app):** Full static 7-sensor suite + local runtime tests and active local verification permitted.
   - **`lab` (own VPS / lab / CTF / infrastructure):** Full active reconnaissance, service probing, exploitation, and privilege escalation permitted within scope.
   - **`restricted` (external third-party VRP / restricted scope):** Strict passive/Safe-Harbor gate (`allow_active_scans = 0`), isolated test accounts only (R51 random neutral tokens), zero aggressive scanning.
4. **Zero Brute Force (R15):** Blind password spraying, dictionary attacks, and unguided payload sweeps are forbidden. Real bugs come from broken invariants, not guessing secrets.
5. **Doors Before Keys (R16) & Ranked Backlog (R17):** Confirm the reachable surface ("door") before investing effort. Retire any route after 2 consecutive attempts without new evidence (`GRAVEYARD`) and pivot coordinates.
6. **Research Mode — From Breaking to Understanding (R18):** Compare target validation against RFCs/reference libraries, hunt sibling variants where a peer guard was omitted, and audit recent commits.
7. **Two-Agent Adversarial Refutation:** The agent proposing a hypothesis (`proposer_agent`) must NEVER verify its own claim. An independent skeptical verifier (`verifier_agent != proposer_agent`) must attempt to refute it upstream before confirming or patching.
8. **Triple-Causal Verification Oracle (R39):** Every critical claim requires **(A)** predicted pre/post state diff, **(B)** unique operator nonce/marker in the effect, and **(C)** a healthy negative control proving the effect disappears without the root-cause trigger.
9. **Compartmentalized External Intel (R37):** External advisories, docs, and commits are hypotheses (`EXTERNAL_CLAIM`), never proof of execution on the target. Sanitize untrusted outputs (`output_sanitizer.py`).
10. **Crisp Output Discipline (R52):** Zero filler, zero repetitive loops, zero theoretical "AI slop". Every rejected hypothesis is logged once with its exact root cause.

---

## 2. Fast Track Router

### Track A — Codebase & Application Auditing (Own Projects, SaaS, OSS, or External Scope)
Load `modules/bug-bounty-source.md` (and `ops/multi-agent-bounty.md` when running parallel workers):

```bash
# 0. One-command workspace bootstrap (runs all 7 static sensors + worker sharding; preset defaults to standard)
python -B ~/.config/opencode/skills/trazer/trazer.py audit quickstart --workspace ./audit-ws --repo <local_repo> --preset <standard|lab|restricted> --workers 3

# 1. Deep static sensors: C++/Rust/Go memory & overflows, AST taint, call-chains, GraphQL doc_ids, client bridges & git diffs
python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <local_repo> --top 25
python -B ~/.config/opencode/skills/trazer/trazer.py audit-src variants <local_repo> --auto
python -B ~/.config/opencode/skills/trazer/trazer.py taint callchain <local_repo> --sink <function_or_file:line>
python -B ~/.config/opencode/skills/trazer/trazer.py taint taint-py <local_repo>
python -B ~/.config/opencode/skills/trazer/trazer.py graphql extract <local_repo_or_bundles>
python -B ~/.config/opencode/skills/trazer/trazer.py client-audit scan <local_repo>
python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scan <local_repo> --commits 25

# 2. Cross-engagement archetype & FP-trap check
python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<observed_sinks_or_keywords>" --lang <lang>

# 3. Propose -> Independent Skeptical Challenge -> R39 Dual Test Proof -> Dedup -> Verified Report
python -B ~/.config/opencode/skills/trazer/trazer.py audit propose --db ./audit-ws/bounty.db --program <program_id> --agent hunter_w1 ...
python -B ~/.config/opencode/skills/trazer/trazer.py audit challenge --db ./audit-ws/bounty.db --claim <CLM-ID> --verifier verificador_adv ...
python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scaffold-test --lang rust --name <slug> --out ./repro_test.rs
python -B ~/.config/opencode/skills/trazer/trazer.py audit-src dedup <local_repo> --query "<technical_keywords>"
python -B ~/.config/opencode/skills/trazer/trazer.py audit prove --db ./audit-ws/bounty.db --claim <CLM-ID> --real-code 1 ...
python -B ~/.config/opencode/skills/trazer/trazer.py audit report --db ./audit-ws/bounty.db --claim <CLM-ID> --out ./audit-ws/report.md
```

### Track B — Live Surface / Application / Infrastructure / Lab Engagement
Load `modules/decision-tree.md` + the matching domain module (`modules/web-app.md`, `modules/bypass-matrix.md`, `modules/llm-ai-security.md`, `modules/ad-network.md`, `modules/cloud-containers.md`, or `modules/privesc-linux-windows.md`):

```bash
python -B ~/.config/opencode/skills/trazer/trazer.py scope ...
python -B ~/.config/opencode/skills/trazer/trazer.py vectors --obs "<service_banner>"
python -B ~/.config/opencode/skills/trazer/trazer.py http diff ...
python -B ~/.config/opencode/skills/trazer/trazer.py patrol ...
```

### Native MCP Mode (Zero Dependencies)
Register `python -B ~/.config/opencode/skills/trazer/trazer.py mcp` as a stdio MCP server to invoke all 19 structured tools directly.
