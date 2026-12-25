<p align="center">
  <img src="assets/banner.jpg" alt="Trazer — Red Hunter · Evidence-Driven Offensive Security Engine" width="100%" />
</p>

<h1 align="center">Trazer</h1>

<p align="center">
  <strong>Red Hunter — Evidence-driven offensive security &amp; authorized red-teaming engine for AI coding agents</strong>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-e11d48.svg?style=flat-square)](LICENSE)
[![Authorized Use Only](https://img.shields.io/badge/Use-Authorized%20Only-111827.svg?style=flat-square)](LEGAL.md)
[![Format: SKILL.md](https://img.shields.io/badge/Format-SKILL.md-0f172a.svg?style=flat-square)](SKILL.md)
[![Security Policy](https://img.shields.io/badge/Security-Policy-1e293b.svg?style=flat-square)](SECURITY.md)

---

> [!CAUTION]
> **AUTHORIZED &amp; LEGITIMATE USE ONLY — LEGAL DISCLAIMER**
>
> **Trazer** is provided strictly for **authorized security testing, defensive research, bug bounty programs within explicit scope, Capture The Flag (CTF) competitions, and isolated laboratory environments**.
>
> **Unauthorized access to computer systems is illegal.** You must obtain **prior, explicit, written authorization** from the system owner before running any active reconnaissance, testing, or assessment against any target.
>
> **NO LIABILITY:** The authors, contributors, and copyright holders assume **no responsibility or liability** for any misuse, unauthorized activity, service disruption, data loss, or legal consequences arising from the use of this software or its documentation. By using this repository, you agree to the full terms in [LEGAL.md](LEGAL.md) and [LICENSE](LICENSE).

---

## Overview

**Trazer** is a modular `SKILL.md` doctrine, decision engine, and Python tooling suite designed for AI agents (Claude Code, OpenCode, Codex, and compatible agent harnesses) performing **authorized red teaming, penetration testing, and vulnerability research**.

Instead of a flat checklist or noisy brute-force loops, Trazer enforces an **evidence-first methodology**:

- **Strict Scope &amp; ROE Gates (Phase 0):** Requires documented Rules of Engagement and enforces target allowlists, blackout windows, and out-of-scope guards (`scope_guard.py`, `engagement_runner.py`).
- **Doors Before Keys (R16) &amp; Ranked Route Backlog (R17):** Scores and prioritizes attack hypotheses dynamically (`route_rank.py`, `vector_matrix.py`) and retires dead techniques with documented root causes.
- **Zero Speculative Brute Force (R15):** Replaces noisy password spraying with live surface analysis, differential testing, version-to-CVE correlation, and business-logic auditing.
- **Triple-Causal Verification Oracles (R39):** Requires state diff, cryptographic binding (nonce/token), and negative control before confirming any critical finding (`ops/verification-oracles.md`).
- **Research &amp; Discovery Mode (R18):** Shifts from exploitation to instrumentation, differential testing, and source/commit analysis when standard patterns do not apply.
- **Causal Regression Harness (R38):** Built-in doctrine linter and regression suite (`doctrine_lint.py`, `regression_harness.py`) to verify rule invariants across updates.

---

## Architecture

| Directory | Contents |
|---|---|
| [`SKILL.md`](SKILL.md) | Core agent skill, master workflow (Phase 0 → Reporting), and operational rules |
| [`OBJECTIVE.md`](OBJECTIVE.md) | Program charter, metrics, iteration model, and declared limits |
| [`modules/`](modules/) | Domain playbooks: Web/API, Bypass Matrix, Active Directory, Cloud/Containers, Mobile/Hardware, Firmware/Binary, LLM/AI Security, Linux/Windows Privesc, GUI Web Lane, Red Ops Infra |
| [`ops/`](ops/) | Operational doctrine: Route Planner, Verification Oracles, OPSEC, Debugging, Alignment Grids (ATT&amp;CK / WSTG / ROE), Reporting, Orchestrator Doctrine |
| [`resources/patterns-library/`](resources/patterns-library/) | Signal-to-pattern index (`signals.md`), service-to-vector catalog (`vectors.md`), and stack playbooks |
| [`resources/recipes/`](resources/recipes/) | Versioned, combat-tested execution recipes (`KB-*.md`) |
| [`resources/scripts/`](resources/scripts/) | Portable Python 3 utilities: `engagement_runner.py`, `scope_guard.py`, `route_rank.py`, `vector_matrix.py`, `http_workbench.py`, `platform_gov.py`, `doctrine_lint.py`, `regression_harness.py`, and more |
| [`resources/targets/targets.md`](resources/targets/targets.md) | Template registry for explicitly authorized targets |

---

## Quick Start

### Claude Code / OpenCode / Agent Harnesses (`SKILL.md`)

Clone the repository into your agent's skills directory:

```bash
# Claude Code / OpenCode (~/.claude/skills/)
git clone https://github.com/davidrscout/trazer.git ~/.claude/skills/trazer
```

```powershell
# Windows (PowerShell)
git clone https://github.com/davidrscout/trazer.git "$env:USERPROFILE\.claude\skills\trazer"
```

### Verify Local Tooling (Offline)

All included scripts use Python 3 standard library modules where possible and include built-in self-tests:

```bash
python -B resources/scripts/doctrine_lint.py
python -B resources/scripts/regression_harness.py
```

---

## Legal, Ethics &amp; Copyright

- **Authorized Use Only:** Read [LEGAL.md](LEGAL.md) before using any module or script.
- **Security Policy:** To report a vulnerability in Trazer itself, see [SECURITY.md](SECURITY.md).
- **License &amp; Copyright:** Copyright © 2026 **Trazer (`davidrscout`)**. Released under the [MIT License](LICENSE). Provided *"AS IS"*, without warranty of any kind.
