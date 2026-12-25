# Contributing to Trazer

Contributions that improve doctrine clarity, defensive/authorized red-teaming methodology, verification oracles, or portable Python tooling are welcome.

## Guidelines

1. **Authorized &amp; Lawful Content Only:** Do not submit private targets, real credentials, proprietary exploit payloads, or anything targeting unauthorized systems. Use RFC 5737 test IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.invalid` domains in all examples and tests.
2. **Evidence-First:** New recipes (`resources/recipes/KB-*.md`) and modules must include clear preconditions, deterministic verification criteria (R39), and known failure modes.
3. **Run Local Checks Before Opening a PR:**
   ```bash
   python -B -m compileall -q resources/scripts
   python -B resources/scripts/doctrine_lint.py
   ```
4. **No Local State:** Never commit `*.db`, `.env`, `loot/`, or `__pycache__/`.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
