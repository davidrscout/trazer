# KB-SYS-01 — Auditor de Memoria, Overflows de Asignación y Lifetimes en C/C++, Rust y Go
Estado: ✅ VERIFICADA | Origen: Motores nativos OSS/clientes (Hermes, JSI, Folly, Buck2, codecs) en Trazer v2.2 | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Al auditar repositorios en C, C++, Rust o Go para localizar overflows aritméticos/desplazamientos de bits antes de reservar memoria (`malloc`, `new[]`, `with_capacity`, `make`), invariantes rotas en bloques `unsafe` de Rust (`set_len`, `from_raw_parts`, `get_unchecked`), `memcpy` sin cota y capturas `[&]`/`[this]` colgantes en lambdas asíncronas.

## Precondiciones verificables
- Código fuente C/C++/Rust/Go en disco local (`resources/scripts/systems_invariant_auditor.py`, stdlib pura, integrado también en `bounty quickstart`).

## Ejecución exacta (argv tipado)
```bash
python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <ruta_repo_local> --top 30
python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit self-test
```

## Parser/salida esperada
Leads ordenados por severidad (`CRITICAL` > `HIGH` > `MEDIUM`) con `archivo:línea`, función contenedora y categoría exacta (`ALLOC_ARITHMETIC_OVERFLOW`, `RUST_UNSAFE_SET_LEN_GAP`, `RUST_UNSAFE_SLICE_NO_BOUNDS`, `RUST_RAW_PTR_SEND_SYNC`, `CPP_MEMCPY_VARIABLE_LEN_NO_BOUND`, `CPP_ASYNC_DANGLING_CAPTURE`).

## Prueba positiva (oráculo R39) — 2026-12-26
- `self-test`: `[PASS] systems_invariant_auditor self-test: findings=6 (5 classes), safe_control_excluded=True` (incluyendo funciones Rust con lifetime `&'static [u8]` y exclusión de control negativo protegido con `__builtin_mul_overflow`).
- Validación sobre código real `ulikunitz/xz` (59 ficheros Go, 483 funciones): aisló solo 5 puntos exactos de aritmética en asignaciones (`#1 [CRITICAL] lzma/treecodecs.go:122 make([]prob, 1<<uint(bits))`).

## Gotchas/confusiones
- Una función `unsafe fn` en Rust traslada parte de las precondiciones al llamador (`FP-TRUSTED-CALLER-02`, marcada `MEDIUM`), mientras que una `pub fn` **segura** que construye `from_raw_parts` sin cota es candidata `CRITICAL` a UB en código seguro: traza siempre los llamadores con `trazer.py taint callchain`.

## Historial versión
v1 (2026-12-26): lanzamiento en Trazer v2.2 junto al fix de lifetimes de Rust (`'a`, `'static`) en `_count_braces_clean`.
