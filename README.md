<div align="center">

<img src="assets/banner.jpg" alt="Trazer — Red Hunter · Evidence-Driven Offensive Security Engine" width="100%" />

# Trazer

### Red Hunter · Evidence-Driven Offensive Security Engine · Self-Auditing Agent Runtime

**A portable, doctrine-governed offensive security &amp; deep code-auditing engine for AI coding agents** (`SKILL.md` + `SKILL-LITE.md` + `/trazer` universal OpenCode command + 35 stdlib-pure Python 3 engines + 19-tool zero-dependency stdio MCP server + 31-table engagement &amp; multi-agent audit SQLite WAL ledgers). Adapts automatically from your initial prompt — whether auditing **your own personal projects and local codebases**, testing **labs / VPS / infrastructure**, or assessing **external restricted scopes (VRP / Bug Bounty)**.

<br>

[![CI](https://github.com/davidrscout/trazer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidrscout/trazer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-e11d48.svg?style=for-the-badge)](LICENSE)
[![Authorized Use Only](https://img.shields.io/badge/Use-Authorized%20Only-111827.svg?style=for-the-badge)](LEGAL.md)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-1e293b.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Format: SKILL.md](https://img.shields.io/badge/Agent%20Standard-SKILL.md-0f172a.svg?style=for-the-badge)](SKILL.md)

<br>

<sub>35 Python engines + unified CLI + 19-tool MCP server · 14 domain modules · 9 operational doctrines · 39 execution recipes · 106 signals · 109 vectors · 19/19 causal guardians</sub>

<br>

**English** · [Español](README.es.md)

</div>

---

> ## 🚨 Security &amp; Misuse Warning — Read This First
>
> **Trazer is published strictly for authorized security testing, defensive engineering, vulnerability research within explicit bug bounty scope, Capture The Flag (CTF) competitions, and isolated laboratory environments.**
>
> Autonomous and AI-assisted offensive tooling can escalate rapidly from reconnaissance to privilege escalation and lateral movement if misdirected. **Unauthorized use is a crime in itself.**
>
> - **Prior written authorization is mandatory.** Never run scanning, probing, fuzzing, or exploitation against any host, domain, API, cloud tenant, or account without explicit written permission and defined Rules of Engagement (ROE).
> - **Respect scope, rate limits, and blackout windows.** Trazer includes fail-closed scope guards (`scope_guard.py`, `engagement_runner.py`), but legal and operational responsibility rests 100% with the human operator.
> - **Comply with applicable law.** Unauthorized intrusion or disruption violates computer crime statutes worldwide (including the US CFAA, EU/Spanish Penal Code Art. 197 bis / 264, UK Computer Misuse Act, and the Budapest Convention).
> - **No warranty, no liability.** This repository is provided **"AS IS"**. The authors, maintainers, and copyright holders assume **zero responsibility or liability** for misuse, unauthorized access, service disruption, data loss, or legal consequences.
>
> If you do not agree to these terms and the full policy in [**LEGAL.md**](LEGAL.md) and [**LICENSE**](LICENSE), do not clone or execute this repository.

---

## Table of Contents

- [Why Trazer?](#why-trazer)
- [Core Architecture &amp; Execution Pipeline](#core-architecture--execution-pipeline)
- [What Trazer Ships (Verified Capabilities)](#what-trazer-ships-verified-capabilities)
  - [1. Governance, Scope &amp; Operator Safety](#1-governance-scope--operator-safety)
  - [2. Decision Engine, Scoring Math &amp; Attack Graph](#2-decision-engine-scoring-math--attack-graph)
  - [3. Verification Oracles &amp; Anti-Hallucination Controls](#3-verification-oracles--anti-hallucination-controls)
  - [4. Domain Playbooks (13 Modules)](#4-domain-playbooks-13-modules)
  - [5. Patterns Library &amp; Execution Recipes](#5-patterns-library--execution-recipes)
- [Python Tooling Suite (35 Scripts + 19-Tool Native MCP Server)](#python-tooling-suite-35-scripts--19-tool-native-mcp-server)
- [Installation](#installation)
- [Quick Start &amp; Offline Verification](#quick-start--offline-verification)
- [Validation Status &amp; Regression Guardians](#validation-status--regression-guardians)
- [Language &amp; Compatibility](#language--compatibility)
- [Governance, Security &amp; Copyright](#governance-security--copyright)

---

## Why Trazer?

Empirical studies of LLM-driven penetration testing agents consistently expose the same three failure modes: **rigid strategy**, **context drift**, and **command/result hallucination** (declaring success from an HTTP `200 OK` login redirect or looping noisy brute-force attacks while ignoring live application surfaces).

**Trazer** solves those failure modes structurally — not with vague prompt tips, but with **enforced state machines, deterministic Python engines, SQLite database constraints, and causal verification oracles**:

- **Evidence or It Does Not Exist (R1 / R10):** No finding, credential, or state transition is accepted without raw command output and verifiable external effect.
- **Host ≠ Target Isolation (R14 / R20):** Hard operational boundary forbidding the agent from reading local operator credentials (`~/.ssh`, `.env`, browser profiles, host repos) or altering host configuration without explicit approval.
- **Doors Before Keys (R16) &amp; Zero Speculative Brute Force (R15):** Bans blind password spraying and speculative tooling campaigns. Every candidate route requires a confirmed surface ("door") and is ranked against alternatives before spending effort.
- **Triple-Causal Verification Oracles (R39):** Critical claims require **(A)** pre/post state diff, **(B)** cryptographic nonce/token binding generated by the operator, and **(C)** a negative control proving the effect disappears without the exploit step.
- **Research &amp; Discovery Mode (R18):** When standard signatures and known vectors fail, the engine shifts formally from *breaking* to *understanding* — instrumenting raw errors, running differential tests against clean baselines, and auditing upstream source/commits/diffs.
- **Error-Output → Decision Engine:** Raw stderr/stdout, protocol anomalies, and differential HTTP errors (`401`/`403`/`404`/`409`/`429`) are treated as diagnostic oracles rather than noise.

---

## Core Architecture &amp; Execution Pipeline

Trazer operates as a deterministic, stateful loop backed by an engagement SQLite WAL database (`engagement.db`, never committed to git):

```mermaid
flowchart LR
    P0["Phase 0<br/>ROE &amp; Scope Gate<br/>(scope_guard.py)"] --> P1["Phase 1<br/>Minimal-Risk Recon<br/>(portscan / banners)"]
    P1 --> P2["Phase 2<br/>Decision Engine<br/>(signals + vector_matrix<br/>+ route_rank.py)"]
    P2 --> P3["Phase 3<br/>Domain Modules<br/>(Web · Bypass · AD<br/>Cloud · AI · GUI)"]
    P3 --> P4["Phase 4<br/>Pivot &amp; Oracles<br/>(R39 Triple-Causal<br/>+ proof_capsule.py)"]
    P4 --> P5["Phase 5<br/>Reporting &amp; Audit<br/>(CVSS · ATT&amp;CK · WSTG)"]
    P4 -. "New surface discovered" .-> P1
```

Every state transition — route scoring, dead-end retirement (`GRAVEYARD`), stuck reflections (`STUCK_REFLECTION`), approvals, undo logs, and verified evidence capsules — is persisted in SQLite (`resources/scripts/init_engagement.sql`, **31 tables**, WAL mode, `PRAGMA foreign_keys = ON`).

---

## What Trazer Ships (Verified Capabilities)

### 1. Governance, Scope &amp; Operator Safety

Trazer assumes both that **the target is scoped** and that **the target may be hostile to the agent** (prompt injection, malicious artifacts, credential lures, honeypots):

- **Fail-Closed Scope Enforcement (`scope_guard.py`, `engagement_runner.py`):** Evaluates every target against explicit allowlists (CIDR ranges, exact hosts, wildcard subdomains `*.sub.lab`, IDNA normalization), out-of-scope exclusions, forbidden destinations, blackout time windows, and emergency `PAUSED`/`HIBERNATED` states. Missing DB or invalid scope fails closed.
- **31-Table SQLite WAL Governance Ledger (`governance_ledger.py`, `init_engagement.sql`):** Tracks engagements, ROE scopes, assets, attack-graph nodes/edges, decisions, negative findings, credentials (by reference, never plaintext secrets in git), undo logs, and audit trails. Enforces `CHECK` constraints for high-risk action classes (`A3`/`A4` under R42) and database `TRIGGER`s for R39 oracle completeness.
- **7-Role RBAC &amp; Two-Person Approval (`platform_gov.py`):** Supports named operator roles, dual-approver enforcement for sensitive actions (preventing self-approval), and structured lab lifecycle management.
- **Target-Artifact Execution Guard (`artifact_guard.py`):** Command-level inspection that flags and gates risky target-controlled operations (deserialization loaders, repository recovery, package installs, runtime execution, credential helpers) before execution.
- **Output Sanitization &amp; Prompt-Injection Defense (`output_sanitizer.py`, `modules/intel-web.md`):** Strips or quarantines untrusted content and enforces strict compartmentalization between read-only web intelligence (`EXTERNAL_CLAIM`) and verified execution evidence (R37).
- **Random Identity Discipline (R51):** Forbids personal names, operator handles, or cross-engagement identifier reuse when creating test accounts; mandates per-engagement random identities and offline API mapping before spending auth rate-limit budgets.

### 2. Decision Engine, Scoring Math &amp; Attack Graph

- **Normalized Route Scoring v2 (`route_rank.py`, `ops/route-planner.md`):**
  Every candidate route is classified (`🔴 Confirmed`, `🟡 Corroborated`, `🟠 Speculative`) and ranked dynamically:

  ```text
  Score = ((Evidence + Impact) * (0.5 + Confidence / 2) * (1 + BackwardBonus)) / (1 + Cost + 0.5 * Risk)
  ```

  - Only the **#1 ranked route** is worked at a time.
  - **2-Attempt Death Rule (R17):** Two consecutive attempts without new evidence move the *technique* to `GRAVEYARD` with its documented failure cause.
  - **Auditable Stuck Reflection:** Before declaring any target exhausted, the engine logs a 5-question structured reflection (`decisions.action = STUCK_REFLECTION`) to prevent premature surrender or blind repetition.
- **Signal Matcher (`signal_matcher.py`) &amp; Vector Matrix (`vector_matrix.py`):**
  - **106 cross-stack signals** across 9 categories (`resources/patterns-library/signals.md`) map observed anomalies to known exploitation chains and common false-positive traps (*CONFUSIONS*).
  - **109 service vectors** across 20 service categories (`resources/patterns-library/vectors.md`) ensure complete, trackable coverage (`VERIFIED` / `LIBRE` / retired) per detected service fingerprint.
- **Single-Command Round Closure (`patrol.py`) &amp; Graph Metrics (`metrics.py`):** Converts round observations into updated ranked backlogs and computes detection/coverage metrics **always with explicit denominators**.

### 3. Verification Oracles &amp; Anti-Hallucination Controls

- **Triple-Causal Verification Standard (`ops/verification-oracles.md`, `http_workbench.py`):**
  Every critical finding must satisfy three independent checks from a fresh session:
  1. **State Diff `[A]`:** Pre-hash vs. post-hash state change matching the exact prediction.
  2. **Cryptographic Binding `[B]`:** A one-time random nonce generated by the operator appears in the observed effect (callback, created artifact, authenticated session marker).
  3. **Negative Control `[C]`:** Running the identical probe *without* the key exploit primitive produces no effect.
- **Tamper-Evident Proof Capsules (`proof_capsule.py`):** Packages commands, outputs, oracle references, and SHA-256 hashes into verifiable evidence bundles.
- **Blind `pass@1` Evaluator (`passat1_eval.py`):** Evaluates runs with strict oracle and timing integrity gates (`IntegrityError` if a `TRUE` verdict lacks `oracle_ref` and measured `t_ms`).
- **Root-Cause Debugging Protocol (`ops/debug-and-finish.md`):** Enforces an 8-step debugging loop (reproduce → read full trace → trace to origin → cheap hypothesis → proven cause → minimal fix → verify → report) with hard retry caps.

### 4. Domain Playbooks (14 Modules)

| Module | Lines | Scope &amp; Key Techniques |
|---|---:|---|
| [`modules/decision-tree.md`](modules/decision-tree.md) | 93 | Master evidence-to-module routing tree (loaded alongside `SKILL.md`) |
| [`modules/bug-bounty-source.md`](modules/bug-bounty-source.md) | 108 | Universal Source-First &amp; Application Logic playbook (`standard` default for own projects, `lab`, or `restricted` for external scopes): 7 static sensors, missing-guard variant hunting, 2-agent adversarial refutation, GraphQL/multi-tenant ACL matrices, R39 proof gate |
| [`modules/web-app.md`](modules/web-app.md) | 227 | Deep HTTP/API auditing: JS/source-map harvesting, GraphQL, auth/session logic, IDOR/BOLA, mass assignment, SSRF, SSTI, SQLi/NoSQLi/CMDi, race conditions |
| [`modules/bypass-matrix.md`](modules/bypass-matrix.md) | 286 | WAF/CDN fingerprinting (Cloudflare, AWS WAF, F5, Imperva, Akamai, Varnish), bypass families F1–F9, HTTP/2 &amp; TE desync (`H2.CL`, `H2.TE`, `0.CL`), cache poisoning/deception, SSRF parser differentials |
| [`modules/llm-ai-security.md`](modules/llm-ai-security.md) | 126 | Direct &amp; indirect prompt injection, tool/MCP abuse, RAG poisoning, system prompt &amp; data exfiltration, agent trust-boundary testing |
| [`modules/ad-network.md`](modules/ad-network.md) | 116 | Active Directory &amp; internal networks: AS-REP, Kerberoasting, NTLM relay, BloodHound, LAPS, delegations, ADCS (`ESC1`–`ESC16`), PKINIT |
| [`modules/cloud-containers.md`](modules/cloud-containers.md) | 105 | AWS/Azure/GCP metadata &amp; IAM privesc, Docker socket &amp; Kubernetes API (`10250`/`2379`/`6443`) security |
| [`modules/entry-points.md`](modules/entry-points.md) | 109 | Non-web initial footholds: FTP, SSH, Telnet, SMB, SNMP, database &amp; mail services |
| [`modules/red-ops-infra.md`](modules/red-ops-infra.md) | 122 | Stable shells, pivoting/tunneling (`ssh`, `chisel`, `socat`), evasion considerations, and engagement cleanup |
| [`modules/intel-web.md`](modules/intel-web.md) | 104 | Compartmented web intelligence (R37): blind vs. open modes, anti-hint-leakage contracts, `EXTERNAL_CLAIM` quarantine |
| [`modules/gui-web-lane.md`](modules/gui-web-lane.md) | 70 | Interactive browser testing via Playwright MCP (R40): accessibility-snapshot-first, mandatory post-auth assertion oracles, `storage_state` persistence |
| [`modules/firmware-binary.md`](modules/firmware-binary.md) | 66 | Firmware extraction, ELF/binary analysis, embedded protocols |
| [`modules/privesc-linux-windows.md`](modules/privesc-linux-windows.md) | 63 | Post-foothold Linux &amp; Windows privilege escalation |
| [`modules/mobile-hardware.md`](modules/mobile-hardware.md) | 48 | Android/iOS APK/IPA static &amp; dynamic analysis, ADB, IoT/hardware interfaces |

### 5. Patterns Library &amp; Execution Recipes

- **Operational Doctrines (`ops/`, 9 files) + Lean Subagent Kernel (`SKILL-LITE.md`):** `multi-agent-bounty.md` (4-role sharded swarm &amp; SQLite-enforced adversarial refutation), `alignment-grids.md` (MITRE ATT&amp;CK v20.1, OWASP WSTG, formal ROE template), `route-planner.md`, `verification-oracles.md`, `opsec.md`, `orchestrator-doctrine.md`, `debug-and-finish.md`, `reporting.md`, `doctrine-index.md`.
- **Patterns Library (`resources/patterns-library/`):**
  - `signals.md` — 106 cross-stack diagnostic signals across 9 sections.
  - `vectors.md` — 109 service vectors across 20 service categories.
  - `bounty-archetypes.json` — Verified source-audit bug archetypes &amp; false-positive traps (`pattern_memory.py`).
  - `stacks/` — Deep stack playbooks (`web-app-stacks.md`, `ad-fullchain.md`, `linux-services-privesc.md`, `federation-chat-integrations.md`).
- **Execution Recipes (`resources/recipes/`, 39 `KB-*.md` files):** Versioned, field-verified recipes with exact preconditions, typed argv commands, expected outputs, positive/negative oracles, and documented failure modes (indexed in [`resources/recipes/README.md`](resources/recipes/README.md)).

---

## Python Tooling Suite (35 Scripts + 19-Tool Native MCP Server)

All scripts live in [`resources/scripts/`](resources/scripts/) and are built on Python 3 standard libraries for zero-friction portability:

| Category | Scripts | Purpose |
|---|---|---|
| **Static Sensors &amp; Multi-Agent v2.3** | `source_auditor.py`, `systems_invariant_auditor.py`, `taint_tracer.py`, `graphql_authz_matrix.py`, `client_surface_auditor.py`, `diff_analyzer.py`, `bounty_pipeline.py`, `pattern_memory.py`, `trazer_mcp.py` | Unfuzzed trust-boundary &amp; missing-guard variant hunter + live GitHub GHSA/PR/Issue `--online` dedup, C/C++/Rust/Go allocation-overflow/`unsafe`/async-lifetime auditor, Python AST taint &amp; cross-file call-chain guard dominators, Relay `doc_id` / GraphQL HTTP-200 differential oracle, Android/iOS/WebView/JSI/`postMessage` static auditor, `git diff` regression scanner + R39 test scaffolder, 1-command `audit quickstart` (7 sensors + sharding, adaptive `standard`/`lab`/`restricted` profiles) + SQLite adversarial refutation, corpus bridge, 19-tool stdio MCP server |
| **Governance &amp; Scope** | `init_engagement.py`, `init_engagement.sql`, `governance_ledger.py`, `engagement_runner.py`, `scope_guard.py`, `platform_gov.py` | 31-table SQLite WAL ledger, fail-closed ROE/scope evaluation, 7-role RBAC, two-person approvals, emergency pause |
| **Decision &amp; Coverage** | `route_rank.py`, `signal_matcher.py`, `vector_matrix.py`, `patrol.py`, `target_hunt.py`, `metrics.py` | Attack-graph scoring v2, signal/vector matching, round closure, target registry ranking, denominator-backed metrics |
| **Testing &amp; Oracles** | `http_workbench.py`, `smuggle_probe.py`, `spa_harvest.py`, `portscan.py`, `session_manager.py`, `telnet_client.py`, `smb_backup_read.py`, `read_ext4.py` | Differential HTTP testing (R39), loopback HTTP desync bench, static SPA endpoint harvester, scoped TCP scanner, session/protocol clients |
| **Safety &amp; QA** | `artifact_guard.py`, `output_sanitizer.py`, `proof_capsule.py`, `doctrine_lint.py`, `regression_harness.py`, `passat1_eval.py`, `bootstrap_portable.py` | Command-level artifact guard, output sanitization, SHA-256 proof capsules, doctrine linting, 19-guardian causal regression harness |

---

## Installation

### OpenCode (`~/.config/opencode/skills/trazer`)

**macOS / Linux:**
```bash
git clone https://github.com/davidrscout/trazer.git
cd trazer && sh install.sh
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/davidrscout/trazer.git
cd trazer
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Or clone directly into your OpenCode skills directory:
```bash
git clone https://github.com/davidrscout/trazer.git ~/.config/opencode/skills/trazer
```

---

## Quick Start &amp; Offline Verification

Every verification command below runs **100% locally and offline** (no external targets contacted):

```bash
# 1. Run doctrine linter + all 19 causal regression guardians in one command
python -B trazer.py check

# 2. Bootstrap a full audit workspace on any local project or repo (runs all 7 static sensors + worker shards)
#    Presets: standard (default, own projects), lab (full active lab), restricted (external passive/Safe-Harbor)
python -B trazer.py audit quickstart --workspace ./audit-ws --repo /path/to/project --workers 3

# 3. Run individual C++/Rust/Go memory, AST taint, call-chain, GraphQL, client bridge, or git diff sensors
python -B trazer.py sys-audit scan /path/to/project --top 25
python -B trazer.py audit-src variants /path/to/project --auto
python -B trazer.py taint callchain /path/to/project --sink decode_frame
python -B trazer.py graphql extract /path/to/bundles_or_repo
python -B trazer.py client-audit scan /path/to/mobile_or_web_repo
python -B trazer.py diff-audit scan /path/to/project --commits 25
python -B trazer.py mcp
```

Example output from `vector_matrix.py --obs "nginx 1.24"`:
```text
VECTOR MATRIX — fingerprint: «nginx 1.24»
Servicios detectados (3): WEB — auth y acceso (80/443/8080/…), WEB — inyección y ejecución, WEB — lógica, estado y superficie

## WEB — auth y acceso (80/443/8080/…) — 7 vectores
  0.80 [corpus 794] web-default-creds        Credenciales default del panel
  0.75 [corpus 786] web-idor                 Forced browse / IDOR-BOLA de objetos
  0.70 [corpus 319] web-sqli-login           SQLi en login (auth bypass)
  0.60 [corpus]     web-jwt                  JWT: none / key confusion / kid
```

---

## Validation Status &amp; Regression Guardians

Trazer ships with automated CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) and a 19-guardian + 9-mutation causal regression harness (`resources/scripts/regression_harness.py`):

| Check / Guardian | What It Verifies | Status |
|---|---|---|
| `compileall` (35 scripts) | Clean Python 3.12 bytecode compilation across the full stdlib engine suite | Verified in CI |
| `doctrine_lint.py` | Formula consistency, rule completeness, live file references, UTF-8/LF hygiene | Verified in CI |
| `G1_SCORING_V2_MATH` | Monotonicity across 6 axes, bonus cap (`<= 0.30`), canonical score ordering | Passing |
| `G2_LOCKOUT_TRIFASICO_CANARY` | Distinguishes `FP-200OK`, lockout/429, witness-blocked, and authenticated markers | Passing |
| `G3_R51_RANDOM_IDENTITY` | 120 unique cross-engagement identities + 9 R51 personal-identifier rejections | Verified in CI |
| `G4_R52_ANTI_WORD_SALAD` | Audits all `.md` files in the repo for generative degeneration (0 hits) | Verified in CI |
| `G5_MOTOR_ERROR_CANONICAL` | `F2`/`F5`/`F1` error-to-decision integrity, R42/R46 gates, Host ≠ Target boundary | Verified in CI |
| `G6_SIGNALS_TRACEABILITY` | 106 signals across 9 sections and 95 stack#pattern references valid | Passing |
| `G7_RECIPES_SECTIONS` | All 39 `KB-*.md` recipes conform to required R48 headers | Passing |
| `G8_TOOL_REGISTRY` | All 13 `TR-*` tool registry IDs unique and schema-valid | Passing |
| `G9_SQLITE_31_CONTRACT` | 31 tables, WAL, `FK=1`, R42 `CHECK`, R39 `TRIGGER`, and dual-approval active | Passing |
| `G10_SCOPE_FAIL_CLOSED` | Missing DB, `PAUSED`/`HIBERNATED`, apex vs wildcard, URL/port, IDNA, CIDR checks | Passing |
| `G11_SOURCE_AUDITOR_AST_VARIANTS` | Python AST + Rust brace variant hunter (`# TODO` comment trap immune) + dedup | Verified in CI |
| `G12_BOUNTY_ADVERSARIAL_SQLITE` | Multi-agent sharding + 5 SQLite negative gates (`verifier != proposer`, real-code PoC, R39 diff) | Verified in CI |
| `G13_PATTERN_MEMORY_ARCHETYPES` | Cross-engagement bug-archetype ranking, FP trap warnings, HexBrain bridge &amp; local learning | Verified in CI |
| `G14_MCP_STDIO_PROTOCOL` | Zero-dependency JSON-RPC 2.0 MCP server (`2024-11-05`, 19 tools, live stdio pipe) | Verified in CI |
| `G15_TAINT_AND_CALLCHAIN_DOMINATORS` | Python AST parameter-to-sink taint + reverse call-chain upstream guard dominators | Verified in CI |
| `G16_GRAPHQL_RELAY_DIFF_ORACLE` | Relay `doc_id` extraction + HTTP-200 GraphQL denial vs partial-leak R39 oracle | Verified in CI |
| `G17_CLIENT_MANIFEST_WEBVIEW_BRIDGE` | Android/iOS manifests (anti-XXE), WebViews, JSI bridges &amp; `postMessage` origins | Verified in CI |
| `G18_GIT_DIFF_REGRESSION_SCAFFOLD` | Unified `git diff` removed-guard/sink scanner + 5-language R39 dual test scaffolder | Verified in CI |
| `G19_SYSTEMS_MEMORY_ARITHMETIC_AUDITOR` | C/C++, Rust (`'a` lifetime-aware) &amp; Go allocation-overflow, `unsafe` &amp; async-capture auditor | Verified in CI |

---

## Language &amp; Compatibility

- **Repository documentation** (`README.md`, `OBJECTIVE.md`, `LEGAL.md`, `CONTRIBUTING.md`, `SECURITY.md`) is maintained in **English** for international clarity.
- **Core operational doctrine** (`SKILL.md`, `modules/`, `ops/`, `resources/recipes/`) is authored in **Spanish** and executes natively across modern multilingual frontier and open-weights LLMs (Claude, Gemini, GPT, DeepSeek, Qwen, GLM) without translation drift.
- **Compatible harnesses:** OpenCode (local models + API models via `~/.config/opencode/skills/trazer`), and any agent runtime supporting `SKILL.md` or stdio MCP (`trazer.py mcp`).

---

## Governance, Security &amp; Copyright

- **Authorized Use &amp; Legal Notice:** Read [**LEGAL.md**](LEGAL.md) before using any part of this repository.
- **Contributing:** See [**CONTRIBUTING.md**](CONTRIBUTING.md) for guidelines, RFC 5737 test-data rules, and pre-PR checks.
- **Security Policy:** To report a vulnerability in Trazer's own scripts, follow [**SECURITY.md**](SECURITY.md).
- **License &amp; Copyright:** Copyright © 2026 **Trazer (`davidrscout`)**. Released under the [**MIT License**](LICENSE). Provided *"AS IS"*, without warranty of any kind.
