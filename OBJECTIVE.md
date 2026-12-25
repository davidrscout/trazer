# Trazer — Program Charter & Engineering Principles

> **Mission:** Evidence-driven, deterministic, and auditable offensive security testing for authorized red teaming, vulnerability research, and bug bounty engagements.

## Core Principles

1. **Evidence or It Didn't Happen (R1 / R10):** No claim is accepted without reproducible command output and verifiable state changes.
2. **Clean Experiments & Honest Baselines (R38):** Every doctrine change is validated against automated invariants and regression tests rather than ad-hoc claims.
3. **Doors Before Keys (R16 / R17):** Confirmed surfaces and ranked hypotheses always precede speculative credential or tooling campaigns.
4. **Zero Speculative Brute Force (R15):** Prioritize live surface analysis, differential testing, version-to-CVE verification, and business-logic auditing over noisy spraying.
5. **Research & Discovery Mode (R18):** When standard patterns do not apply, shift from exploitation to instrumentation, differential testing against clean baselines, targeted fuzzing, and upstream source/diff auditing.
6. **Continuous Compounding:** Every completed engagement produces auditable logs, structured post-mortems, and versioned pattern/recipe updates.

## Roadmap

- **Phase 1 — Core Doctrine & Tooling:** Modular `SKILL.md`, domain playbooks (`modules/`), operational doctrines (`ops/`), and portable Python 3 utilities (`resources/scripts/`).
- **Phase 2 — Causal Regression Harness:** Automated doctrine linting, scoring math invariants, scope fail-closed tests, and SQLite ledger contract verification.
- **Phase 3 — Research & Discovery Workflows:** Structured source-first and differential-testing workflows for complex web, API, LLM/AI, and protocol targets.
- **Phase 4 — Authorized Production Assessments:** Full ROE enforcement, multi-agent governance, triple-causal verification oracles (R39), and executive/technical reporting.

## Declared Boundaries

- **Authorized Scope Only:** All active testing requires explicit written permission and documented Rules of Engagement (see [LEGAL.md](LEGAL.md)).
- **Human-in-the-Loop Verification:** Critical findings, scope exceptions, and high-impact actions require explicit operator review and reproducible proof-of-concept validation.
