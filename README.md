<p align="center">
  <img src="assets/banner.jpg" alt="Trazer — Red Hunter · Offensive Security Engine" width="100%" />
</p>

<h1 align="center">Trazer</h1>

<p align="center">
  <strong>Red Hunter — Evidence-Driven Offensive Security Engine for AI Coding Agents</strong>
</p>

<p align="center">
  <a href="https://github.com/davidrscout/trazer/actions/workflows/ci.yml"><img src="https://github.com/davidrscout/trazer/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-e11d48.svg?style=flat-square" alt="License: MIT" /></a>
  <a href="LEGAL.md"><img src="https://img.shields.io/badge/Use-Authorized%20Only-111827.svg?style=flat-square" alt="Authorized Use Only" /></a>
  <a href="SKILL.md"><img src="https://img.shields.io/badge/Standard-SKILL.md-0f172a.svg?style=flat-square" alt="SKILL.md" /></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.10%2B-1e293b.svg?style=flat-square" alt="Python 3.10+" /></a>
</p>

---

> [!CAUTION]
> **AUTHORIZED &amp; LEGITIMATE USE ONLY — LEGAL DISCLAIMER**
>
> **Trazer** (*Red Hunter*) is designed and published strictly for **authorized penetration testing, red team engagements with written Rules of Engagement (ROE), bug bounty programs within explicit scope, CTF competitions, and isolated laboratory environments**.
>
> **Unauthorized access to computer systems is illegal.** You must hold **prior, explicit, written permission** from the system owner before running any active reconnaissance or testing.
>
> **NO LIABILITY:** The authors and copyright holders provide this repository **"AS IS"** and assume **zero responsibility or liability** for misuse, unauthorized activity, service disruption, or legal consequences. Read [LEGAL.md](LEGAL.md) and [LICENSE](LICENSE) before use.

---

## Why Trazer?

Most AI security prompts devolve into noisy scanners, command hallucinations, or unverified "AI slop" reports. **Trazer** replaces ad-hoc prompting with a **deterministic, evidence-first operational doctrine** backed by portable Python 3 tooling:

- **Fail-Closed Scope &amp; ROE Enforcement (Phase 0):** Enforces target allowlists, out-of-scope exclusions, and blackout windows before active commands run (`scope_guard.py`, `engagement_runner.py`).
- **Doors Before Keys (R16) &amp; Ranked Backlog (R17):** Scores candidate attack paths dynamically (`route_rank.py`, `vector_matrix.py`), works the highest-signal hypothesis first, and retires dead routes with documented root causes.
- **Zero Speculative Brute Force (R15):** Bans noisy password spraying in favor of live surface enumeration, differential testing, version-to-CVE analysis, and business-logic auditing.
- **Triple-Causal Verification Oracles (R39):** Every critical claim requires **(A)** state diff, **(B)** cryptographic nonce/token binding, and **(C)** negative control (`ops/verification-oracles.md`).
- **Research &amp; Discovery Mode (R18):** Transitions from known-pattern exploitation to instrumentation, differential testing, and source/commit auditing when standard signatures do not match.
- **Self-Auditing Doctrine &amp; Regression Harness (R38):** Includes automated linting (`doctrine_lint.py`) and invariant checks (`regression_harness.py`) verified on every commit via CI.

---

## Operational Architecture

```mermaid
flowchart LR
    P0["Phase 0<br/>ROE &amp; Scope Gate"] --> P1["Phase 1<br/>Minimal-Risk Recon"]
    P1 --> P2["Phase 2<br/>Decision Engine<br/>(Signals + Vectors + Backlog)"]
    P2 --> P3["Phase 3<br/>Domain Playbooks<br/>(Web · AD · Cloud · AI · Mobile)"]
    P3 --> P4["Phase 4<br/>Pivot &amp; Triple-Causal<br/>Oracles (R39)"]
    P4 --> R["Reporting<br/>CVSS · PoC · Remediation"]
```

---

## Repository Structure

| Component | Path | Description |
|---|---|---|
| **Core Skill** | [`SKILL.md`](SKILL.md) | Master operational workflow, rules R1–R52, and decision engine |
| **Program Charter** | [`OBJECTIVE.md`](OBJECTIVE.md) | Engineering principles, roadmap, and declared operational limits |
| **Domain Modules (12)** | [`modules/`](modules/) | Web/API, Bypass Matrix, Active Directory, Cloud/K8s, Mobile/Hardware, Firmware/Binary, LLM/AI Security, Linux/Windows Privesc, GUI Web Lane, Web Intel, Entry Points, Red Ops Infra |
| **Ops Doctrines (8)** | [`ops/`](ops/) | Route Planner, Verification Oracles, OPSEC, Root-Cause Debugging, ATT&amp;CK/WSTG/ROE Grids, Reporting, Orchestrator Doctrine, Doctrine Index |
| **Patterns Library** | [`resources/patterns-library/`](resources/patterns-library/) | 106 cross-stack signals (`signals.md`), 109 service vectors (`vectors.md`), and stack playbooks |
| **Execution Recipes (31)** | [`resources/recipes/`](resources/recipes/) | Versioned, verified operational recipes (`KB-*.md`) |
| **Python Tooling (27)** | [`resources/scripts/`](resources/scripts/) | Portable stdlib-first CLI tools for scope guarding, route ranking, vector mapping, HTTP diffing, governance ledger, and doctrine linting |
| **Target Registry Template** | [`resources/targets/targets.md`](resources/targets/targets.md) | Clean template for explicitly authorized targets |

*(Note: Core doctrine files inside `SKILL.md`, `modules/`, and `ops/` are authored in Spanish and work natively across modern multilingual LLMs.)*

---

## Installation

### Quick Install (Claude Code / OpenCode / Compatible Harnesses)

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

Or clone directly into `~/.claude/skills/trazer` (also supported by OpenCode via `~/.config/opencode/skills/trazer`).

---

## Local Verification &amp; CLI Examples

All scripts can be verified offline without touching external networks:

```bash
# 1. Verify doctrine coherence and internal links
python -B resources/scripts/doctrine_lint.py

# 2. Query known attack vectors for an observed service fingerprint
python -B resources/scripts/vector_matrix.py --obs "nginx 1.24 + graphql + jwt"

# 3. Validate scope guard self-tests (RFC 5737 test ranges)
python -B resources/scripts/scope_guard.py --self-test
```

---

## Governance, Security &amp; Legal

- **Authorized Use Policy:** Read [LEGAL.md](LEGAL.md) before using any module or script.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and PR requirements.
- **Security Policy:** Report vulnerabilities in Trazer's own scripts privately via [SECURITY.md](SECURITY.md).
- **Copyright &amp; License:** Copyright © 2026 **Trazer (`davidrscout`)**. Released under the [MIT License](LICENSE).
