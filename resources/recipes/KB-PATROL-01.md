# KB-PATROL-01 — Cierre de ronda en un comando: observaciones → backlog rankeado → próxima acción
Estado: ✅ verificada con `--self-test` | Origen: consolidación de motores propios (signal_matcher + route_rank + engagement_runner) | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
Cuando termina una ronda de engagement (tras `record-step`, tras descubrir superficie nueva, o al reanudar un engagement en frío) y necesitas el estado vivo cruzado en UN solo informe: backlog rankeado con Score v2, advisory R17/R34, la próxima acción concreta (lease de la ruta #1), puertas que esperan evidencia (R16), graveyard con cooldown vivo y locks activos (R24). También cuando un agente retoma el trabajo sin memoria de la sesión: patrol reconstruye «qué toca» desde `engagement.db` sin rastreear el host.

## Precondiciones verificables
1. `engagement.db` inicializada y engagement creado con `engagement_runner.py start` (patrol es fail-closed: DB o engagement ausente → rc=2 con mensaje, nunca ronda fantasma).
2. Python 3.10+ stdlib puro; los scripts hermanos (`signal_matcher.py`, `route_rank.py`, `init_engagement.py`) en el mismo directorio — patrol los invoca por subprocess con el mismo intérprete (`sys.executable -B`).
3. Al menos una arista sembrada (vía `signal_matcher --seed-db` con observaciones o `route_rank add-edge`) para que el backlog tenga contenido; backlog vacío es estado válido y lo declara.
4. Doctrina de `ops/route-planner.md` presente: patrol NO decide — rankea y cruza estado; el juicio (trabajar la #1, timeboxes, backtracking R12) sigue siendo del operador/agente.

## Ejecución exacta
```bash
# Auto-prueba (fixture end-to-end: engagement vivo + arista viva + arista muerta 2x)
python -B resources/scripts/patrol.py --self-test

# Ronda con observaciones nuevas (ingesta P1 + rescore P2 + rank P3 + estado P4 + informe P5)
python -B resources/scripts/patrol.py --db engagement.db --eng eng_01 --obs "401 en /admin con cookie ausente" --top 8

# Ronda en frío (re-rank del grafo existente, sin ingesta) + informe a fichero
python -B resources/scripts/patrol.py --db engagement.db --eng eng_01 --from-db --out PATROL.md
```
Salida: informe Markdown completo por stdout (secciones: cabecera con fase/counts, «Backlog rankeado», «Advisories del motor», «Próxima acción» con el argv exacto de `acquire-next`, «Puertas que esperan evidencia», «Graveyard activo», «Locks activos») y copia en `--out` si se pide. Códigos: 0 ronda completa · 2 fail-closed (DB/engagement ausente o motor hijo caído).

## Parser/salida esperada
Salida real verificada de `python -B resources/scripts/patrol.py --self-test`:
```text
SELF-TEST PASS: ronda completa — backlog con e1 rankeada, próxima acción emitida, e2 en graveyard 2x, puertas R16 listadas, DB ausente fail-closed rc=2
```
El informe real empieza con `# PATROL — <eng> — ronda <UTC>` y la tabla del backlog es la MISMA tabla canónica de `ops/route-planner.md` (render_markdown de route_rank, cero cálculo manual en patrol). La sección «Próxima acción» emite literalmente `python -B resources/scripts/engagement_runner.py --db <db> --eng <eng> acquire-next --agent ORQ --edge <id>` cuando la #1 no tiene lease, o avisa del dueño del lease si lo tiene.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
1. `--self-test` termina con rc=0 e imprime `SELF-TEST PASS` con las cinco aserciones (e1 rankeada, próxima acción emitida, e2 en graveyard `no_evidence_2x`, sección de puertas, DB ausente rc=2).
2. En engagement vivo: el `--edge` de «Próxima acción» coincide con la #1 del backlog impreso y con `route_rank rank --format json` ejecutado a mano minutos antes (mismo motor, mismo orden — patrol no reordena).
3. Una arista con 2 intentos `no_evidence` desaparece del backlog y aparece en «Graveyard activo» con causa `no_evidence_2x` y cooldown vivo (360 min por defecto).
4. DB inexistente o engagement inexistente → rc=2 y mensaje `[patrol] FAIL-CLOSED: …` en stderr; cero filas impresas (no hay ronda fantasma).
5. Ejecutar patrol DOS veces seguidas sin cambios produce el mismo backlog (determinismo: rescore es función pura de las columnas de edges; el único estado que cambia son locks caducados, podados y contados).

## Gotchas/confusiones
- **Patrol no es el cerebro**: no clasifica puertas ni decide timeboxes — eso es R16/R17 del operador. Si el informe dice «Próxima acción: acquire-next e1», la evidencia de e1 la puso quien sembró la arista; patrol solo la rankea.
- **Backlog vacío ≠ error**: significa cero aristas vivas. La salida lo declara y manda sembrar (P1) o registrar puertas (`register-door`); no es fallo de patrol.
- **La sección de puertas lista UNCONFIRMED y CONFIRMED**: CONFIRMED-pendiente significa puerta existe pero no abierta — llave barata sí, llave cara sigue esperando evidencia (R16).
- **Graveyard con cooldown**: una firma muerta reaparece viva en el backlog cuando `cooldown_until` pasa — no resucitar a mano; el motor lo hace solo (R12 backtracking con causa documentada).
- **`--obs` duplica trabajo si ya está en DB**: signal_matcher deduplica por firma de señal, pero re-sembrar lo mismo cada ronda infla `commands_log`; usar `--from-db` en rondas de reanuda.
- **Subprocess, no import, para signal_matcher/route_rank CLI**: patrol llama los CLIs hermanos (contrato estable argv+JSON); solo `render_markdown` se importa para no duplicar la tabla canónica.

## Historial versión
- v1 (2026-12-24): creación de `resources/scripts/patrol.py` y documentación operativa R48 en `resources/recipes/KB-PATROL-01.md`. Self-test end-to-end en verde (fixture con arista viva + muerta 2x + fail-closed); entrada cableada en `bootstrap_portable.py`. Pendiente: primera ronda real de engagement para certificar heurísticas de ingesta en campo.
