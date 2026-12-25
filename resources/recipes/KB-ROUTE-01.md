# KB-ROUTE-01 — Ranking determinista del camino, leases, heartbeat y muerte 2x sobre `engagement.db`
Estado: ✅ verificada con self-test determinista sobre 31 tablas | Origen: Cierre de brecha método→código (R11/R12/R16/R17/R24/R28/R34) | Fecha-última-prueba: 2026-12-24

## ¿Cuándo? (señal-disparo exacta)
Al entrar en FASE 2 o tras cualquier hallazgo nuevo en `engagement.db`, para calcular el Score v2, bloquear la ruta activa, registrar intentos sin evidencia y generar la tabla viva del backlog sin cálculo manual.

## Precondiciones verificables
1. Python 3.10+ stdlib (`sqlite3`, cero dependencias externas).
2. Base inicializada con `python resources/scripts/init_engagement.py init --db engagement.db`.
3. Nodos de posición y puerta registrados antes de crear aristas (`add-node`).

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/route_rank.py self-test
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 add-node --id n_pos --kind position --ref local:init --label "Posicion inicial" --state REACHED --conf 1.0
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 add-node --id n_door --kind door --ref tcp:8080 --label "Servicio 8080" --state OBSERVED --conf 0.9
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 add-edge --id e_01 --src n_pos --dst n_door --technique check_config --evid 3 --impact 5 --conf 0.5 --cost 0 --risk 0
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 rank --format markdown
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 lock --edge e_01 --agent agent_eje_1 --ttl-min 10
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 heartbeat --edge e_01 --agent agent_eje_1 --ttl-min 10
python resources/scripts/route_rank.py --db engagement.db --eng eng_01 attempt --edge e_01 --outcome no_evidence --action probe_1
```

## Parser/salida esperada
En `self-test` y `rank`:
```
FORMULA-V2 OK (min=0 -> 6.00 > horas=3 -> 1.50)
R16-R28-GATES OK (bonus>0.30 rechazado; KEY_WITHOUT_DOOR detectado)
R24-LOCK + HEARTBEAT OK (TTL 10m, heartbeat válido y rechazo ajeno verificados)
R17-GRAVEYARD + R12-BACKTRACK + COOLDOWN-6H OK (2x sin evidencia -> +6h + salto a hermana)
R1-VERIFY + FRONTIER-UNLOCK + MARKDOWN OK
TIEBREAKER-3LVL OK (coste -> captured_at reciente -> edge_id lexicográfico)
SELF-TEST PASS (fórmula v2 + R16/R28 + R24 locks/heartbeat + R17 graveyard 2x/+6h + R12 backtrack + tiebreak 3 niveles)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. `calc --evid 3 --impact 5 --conf 0.5 --cost 0` devuelve `score=6.0`, mientras `--cost 3` devuelve `score=1.5` (el coste divide, nunca multiplica).
2. `rank` aplica el desempate determinista de 3 niveles: `(1) menor coste -> (2) evidencia más reciente (captured_at) -> (3) edge.id lexicográfico`.
3. `lock` usa TTL por defecto de `10` minutos (`600s`), `heartbeat` renueva `heartbeat_at`, `lease_expires_at` y `missions.expires_at`, y falla cerrado (`R24 HEARTBEAT_DENIED`) ante agente distinto o lease expirado.
4. Dos llamadas `attempt --outcome no_evidence` sobre la misma arista la mueven a `GRAVEYARD`, insertan fila `no_evidence_2x` en `negative_findings` con `cooldown_until = NOW()+6h` (`360` min) por defecto y devuelven `backtrack.sibling_routes`.
5. `attempt --outcome verified` falla con error R1 si no se pasa un `--evidence-id` previamente registrado en `evidence`.

## Gotchas/confusiones (CONFUSIONES minadas)
- Coste alto = ruta cara (`0=min`, `3=horas`, `5=días`): invertir la escala al insertar una arista reproduce el fallo histórico #9.
- `HYPOTHESIS` vs `READY`: las rutas detrás de una puerta aún no abierta se crean con `--status HYPOTHESIS`; al verificar la arista padre con evidencia real, el motor las promueve automáticamente a `READY`.
- Si una combinación `src->dst::technique` ya figura en `negative_findings` sin cooldown vencido, `add-edge` la mantiene en `GRAVEYARD` para impedir reabrir pozos muertos.

## Historial versión
v1 (2026-12-11): creación de receta y motor ejecutable `resources/scripts/route_rank.py` conectando `edges`, `route_locks`, `missions`, `decisions`, `evidence` y `negative_findings`.
v2 (2026-12-12): desempate determinista de 3 niveles (`cost` -> `captured_at` -> `edge_id`), cooldown `+6h` por defecto en `no_evidence_2x`, lease R24 por defecto a `10` min (`600s`) y subcomando `heartbeat`.
