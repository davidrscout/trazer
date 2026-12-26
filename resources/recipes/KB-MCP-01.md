# KB-MCP-01 — Servidor MCP Nativo Stdio sin Dependencias (`trazer_mcp.py`)
Estado: ✅ VERIFICADA | Origen: Escalabilidad de herramientas Trazer v2.0 (Claude Code / Cursor / Codex / T3) | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Cuando se desea conectar Trazer directamente como servidor Model Context Protocol (MCP) a un agente o IDE para exponer sus motores deterministas como herramientas tipadas JSON-RPC 2.0 sin depender de llamadas manuales por shell.

## Precondiciones verificables
- Python 3.10+ en el sistema (`resources/scripts/trazer_mcp.py` utiliza únicamente stdlib; cero paquetes `pip` externos).
- Ruta absoluta a `trazer.py` registrada en la configuración MCP del cliente (`command: "python"`, `args: ["-B", "/ruta/a/trazer/trazer.py", "mcp"]`).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py mcp --self-test
python -B trazer.py mcp
```

## Parser/salida esperada
- En modo `--self-test`: `[PASS] trazer_mcp self-test: 19 MCP tools verified (2024-11-05)`.
- En modo servidor (`stdio`): responde a `initialize`, `ping`, `tools/list` y `tools/call` auto-detectando tanto JSON-RPC delimitado por nueva línea como cabeceras `Content-Length:`. Expone 19 herramientas (`trazer_audit_surface`, `trazer_hunt_variants`, `trazer_dedup_check`, `trazer_diff_hunt`, `trazer_memory_match`, `trazer_bounty_init`, `trazer_bounty_shard`, `trazer_bounty_propose`, `trazer_bounty_challenge`, `trazer_bounty_prove`, `trazer_bounty_report`, `trazer_bounty_quickstart`, `trazer_taint_python`, `trazer_taint_callchain`, `trazer_graphql_extract`, `trazer_graphql_eval_diff`, `trazer_client_audit`, `trazer_diff_audit`, `trazer_systems_audit`).

## Prueba positiva (oráculo R39) — 2026-12-26
Verificado el ciclo JSON-RPC completo en memoria (`run_self_test`):
- `initialize` negocia versión `2024-11-05` y `notifications/initialized` no contamina `stdout`.
- `tools/call` sobre `trazer_memory_match` devuelve `ARCH-SPEC-ALLOC-01` (`isError: false`).
- Control negativo: invocar `trazer_bounty_challenge` con `verifier_agent == proposer_agent` captura el `IntegrityError` de SQLite y devuelve `isError: true` limpio sin tumbar el proceso MCP.

## Gotchas/confusiones
- **Jamás imprimir logs de depuración en `stdout` dentro de herramientas MCP:** el canal `stdout` pertenece exclusivamente al transporte JSON-RPC; cualquier diagnóstico auxiliar debe ir a `stderr` o retornarse estructurado dentro del resultado JSON.
- Siempre pasar `-B` a Python para evitar generación de `__pycache__` en directorios compartidos o pendrives de auditoría.

## Historial versión
v1 (2026-12-26): servidor MCP stdio dual-framing (newline JSON-RPC + `Content-Length`) integrado en `trazer.py mcp` con 19 herramientas verificadas sobre tuberías reales `stdin`/`stdout`.
