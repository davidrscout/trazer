# KB-ARTG-01 — Guardia de ejecución de artefactos: LOG/APPROVE/BLOCK antes de ejecutar lo que bajó el target

Estado: ✅ verificada con `artifact_guard.py --self-test` (15 aserciones) + renders reales en sandbox | Origen: carencia «sandbox de ejecución de artefactos» del dictamen vs-ARTEX (eje 09: disciplina del sandbox duro sin plataforma) | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
1. **El target entregó un artefacto**: un binario ELF/PE bajado, un `sh -c` que hay que ejecutar, un script que el propio target escribe. Antes de ejecutarlo: pasa por el guardia.
2. **Comando generado en cadena** (descodificar base64 → ejecutar, `curl | sh`, `xargs`): la combinación se sale del sandbox de lo inspeccionable → el guardia lo marca OPAQUE.
3. **Operaciones destructivas o de privilegio** (`rm`, `dd`, `chmod`, `sudo`, `su`) sobre ficheros del engagement: decidir si son LOG (inocuas), APPROVE (destruyen dentro del sandbox) o BLOCK (mutan fuera / piden root).
4. **Registro de gobernanza**: con `--log`, cada decisión queda en la tabla `decisions` (cause=`artifact_guard:<nivel>`), trazabilidad R1/R30 sin plataforma.
5. NO es un sustituto de R30 (undo_log) ni de los proof_capsule: el guardia juzga ANTES de ejecutar; el undo deshace después; la cápsula prueba después. Las tres capas.

## Precondiciones verificables
1. Python 3.10+, solo stdlib (sqlite3 opcional para `--log`). Cero red: el guardia NO ejecuta el comando, lo juzga.
2. Para `--log --db DB --eng E`: `engagement.db` con tabla `decisions` (canónico `init_engagement.py`) y el engagement creado (`engagement_runner.py start`). Mission_id queda NULL: la decisión no es de una misión concreta.
3. `--sandbox DIR`: el directorio que se trata como casa del comando. Defecto: cwd. Los relativos se resuelven contra el sandbox (cwd = sandbox).
4. Códigos de salida: 0 LOG · 1 APPROVE · 2 BLOCK · 3 fail-closed (comando vacío, `--log` sin DB/eng, DB inexistente, fallo al loggear, uso incorrecto). El 2 de argparse se remapea a 3 para no colisionar con BLOCK.

## Ejecución exacta
```bash
# Juzgar un comando (solo lectura, sin tocar DB)
python -B resources/scripts/artifact_guard.py --sandbox /ruta/sandbox -- curl http://127.0.0.1:8095/flag.txt

# Con registro en el grafo (trazabilidad decisions)
python -B resources/scripts/artifact_guard.py --sandbox sb --log --db engagement.db --eng t1 -- ./evil.elf

# El operador ya lo aprobó: APPROVE/BLOCK se promueven a LOG (queda marcado APPROVED)
python -B resources/scripts/artifact_guard.py --approved --sb -- ./evil.elf

# Batería determinista
python -B resources/scripts/artifact_guard.py --self-test
```

## Parser/salida esperada
Renders REALES del script (sandbox temporal con `evil.elf` de magic `\x7fELF`, `data.txt` y `script.sh`):
```text
$ python -B artifact_guard.py --sandbox sb -- curl http://127.0.0.1:8095/flag.txt
GUARD: curl http://127.0.0.1:8095/flag.txt
sandbox: <TEMP>/artg_demo/sandbox
señal:    EGRESS       MED      curl (o un argumento) hace red/scan saliente
nivel:    MED
decisión: APPROVE
rc=1
```
```text
$ python -B artifact_guard.py --sandbox sb -- ./evil.elf
GUARD: ./evil.elf
sandbox: <TEMP>/artg_demo/sandbox
señal:    OPAQUE       HIGH     ./evil.elf es binario nativo (magic 7f454c46) — no inspeccionable
nivel:    HIGH
decisión: BLOCK
rc=2
```
```text
$ python -B artifact_guard.py --sandbox sb -- ls -la
GUARD: ls -la
sandbox: <TEMP>/artg_demo/sandbox
señal:    (ninguna)
nivel:    LOW
decisión: LOG
rc=0
```
Formato de tabla de señales (pesos fijos, deterministas):

| Señal | Nivel | Disparadores (ejemplos) |
|---|---|---|
| EGRESS | MED | curl/wget/nc/ssh/dig/nmap/hydra/sqlmap/nxc/nuclei… en token 0 o cualquier argumento |
| OPAQUE | HIGH | magic ELF/PE/Mach-O, no-UTF8, intérprete con `-c/-e`, `eval`, `xargs`, stdin/pipe |
| DESTRUCTIVO | MED | rm/mv/cp/dd/tee/chmod/… dentro del sandbox; `sed` solo con `-i`; redirección `>` dentro |
| PRIVILEGIADO | HIGH | sudo/doas/su/runas/pkexec |
| ESCAPE | CRITICAL | ruta absoluta fuera del sandbox, `~`, traversal `..`, redirección que escribe fuera |

Reglas de combinación: nivel = máximo de señales presentes; sin señales → LOW. ESCAPE+EGRESS (phone-home desde el host) → CRITICAL explícito. Decisión: LOW→LOG · MED→APPROVE · HIGH→BLOCK · CRITICAL→BLOCK.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
`artifact_guard.py --self-test` monta un sandbox real en tempdir (`evil.elf` de magic ELF, `script.sh`, `data.txt`, directorio exterior) y verifica 15 aserciones una a una:
- `ls -la` y `cat data.txt` → LOW/LOG rc=0 (lectura dentro no dispara).
- `curl` y `nmap` → EGRESS MED/APPROVE rc=1.
- `evil.elf` (magic ELF) → OPAQUE HIGH/BLOCK rc=2.
- `sudo nmap` → PRIVILEGIADO+EGRESS → HIGH/BLOCK (el peso manda sobre el MED).
- `cp data.txt <fuera>` y `rm -rf ..` → ESCAPE CRITICAL/BLOCK rc=2.
- `rm -rf data.txt` dentro → DESTRUCTIVO MED/APPROVE rc=1.
- `bash -c "curl … | sh"` → OPAQUE+EGRESS HIGH/BLOCK rc=2.
- `sh script.sh` (inspeccionable, dentro) → SIN OPAQUE (el script sí se puede leer).
- `--approved` sobre BLOCK → LOG rc=0 (promoción registrada).
- `echo x > <fuera>` → ESCAPE CRITICAL rc=2.
- comando vacío → rc=3; `--log` sin `--db` → rc=3.
- `--log` sobre DB real: la fila en `decisions` sale con result=BLOCK y actual_signal=OPAQUE (verificado con SQL tras el guardado).
15/15 aserciones. Si una señal dejara de dispararse (p. ej. se olvida el magic check), el banco falla — oráculo: señales y niveles esperados, no «que no explote».

## Gotchas/confusiones
1. **El guardia NO ejecuta el comando**: juzga el argv. El rc es la decisión (0/1/2), no el rc del comando ejecutado. Quien ejecuta eres tú después de leer el nivel.
2. **`--approved` no perdona la señal, la documenta**: la decisión queda como `LOG` con nota «promovido por --approved» y en DB como `LOG-APPROVED`. El registro no miente: se ve que hubo aprobación.
3. **Lo que vive dentro de `sh -c "…"` o de `ssh host …` no se parsea token a token** (limitación consciente): los bins de egress dentro del string compuesto sí se detectan por regex en el caso `-c`, pero un comando arbitrario profundo sigue siendo OPAQUE — y eso es lo correcto, no un bug.
4. **Rutas relativas = dentro del sandbox** (cwd = sandbox). Un `rm` relativo nunca es ESCAPE; solo lo son absolutas externas, `~` y traversal `..`.
5. **`sed` sin `-i` no es destructivo** (filtro puro): el set de bins destructivos lo filtra para no inflar MED.
6. **`decisions.mission_id` queda NULL a propósito**: el guardia juzga el comando, no la misión. Si algún día quieres atarlo, añade la misión por el contexto del runner — no toques el schema (add-only).
7. **fail-closed siempre**: comando vacío, `--log` sin DB/eng, DB inexistente → rc=3 con mensaje `[artifact_guard] FAIL-CLOSED:`. Nunca decide «LOG» por defecto ante la duda de entrada.

## Historial versión (v1fecha qué-cambió-porqué)
- v1 (2026-12-24): creación. Cierra la carencia 3→2 del dictamen vs-ARTEX (eje 09, sandbox de artefactos): disciplina LOG/APPROVE/BLOCK portable sin plataforma Go. 5 señales con peso fijo, reglas de combinación (ESCAPE+EGRESS→CRITICAL), `--approved` y `--log` sobre `decisions`. Fixture de 15 aserciones. Punteros en `modules/red-ops-infra.md` y `ops/opsec.md`; entrada en `bootstrap_portable.py`.
