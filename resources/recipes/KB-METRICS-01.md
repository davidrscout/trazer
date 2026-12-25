# KB-METRICS-01 — Métricas de detección del grafo CON denominadores: tasa de detección, falsos positivos, resurrección, cooldown, puertas y coste
Estado: ✅ verificada con `metrics.py --self-test` (14 aserciones, cifras esperadas exactas) + render real | Origen: brecha «el grafo explora pero no se mide» (ARTEX 07: métricas con denominador) | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
1. **Cierre de fase o de engagement**: antes de escribir el informe, ¿cuántas aristas se verificaron sobre las intentadas? Sin denominador, «encontramos 3 fallos» no significa nada.
2. **Sospecha de sobreexploración**: la tasa de falsos positivos (aristas muertas QUE TENÍAN evidencia) dice si las evidencias engañan o si el grafo se emociona con humo.
3. **Auditoría del motor entre engagements**: resurrección (rutas que murieron 2x y volvieron con verified) y cooldown activo (firmas en enfriamiento) revelan si la memoria negativa funciona.
4. **Cobertura R16**: qué puertas siguen esperando evidencia — el backlog vivo del engagement.
5. **Coste por éxito**: comandos por arista verificada (`commands_log` / VERIFIED) — el número que justifica (o condena) cada herramienta del registro.

## Precondiciones verificables
1. `engagement.db` inicializado (`init_engagement.py init`) con al menos un engagement (`engagement_runner.py start`).
2. Tablas del canónico: `edges`, `negative_findings`, `doors`, `commands_log` (+ `missions` para el coste). Si alguna falta, el schema es de versión vieja → regenerar con `init` (add-only, no pisa).
3. `metrics.py` es pure stdlib (sqlite3): cero red, cero dependencias. Python 3.10+.
4. Complementa a `passat1_eval.py` (pass@1 del agente sobre `passat1_*`); NO las sustituye: esta receta mide el GRAFO, aquella mide al AGENTE.

## Ejecución exacta
```bash
# Tabla humana con denominadores (la que se pega al informe)
python -B resources/scripts/metrics.py --db engagement.db --eng t1

# JSON para encadenar (otras herramientas / informes automáticos)
python -B resources/scripts/metrics.py --db engagement.db --eng t1 --json

# Batería determinista (cifras esperadas exactas, fixture en tempdir)
python -B resources/scripts/metrics.py --self-test
```
Códigos: 0 ejecutado · 2 fail-closed (DB ausente, engagement inexistente, args mal).

## Parser/salida esperada
Render REAL de `metrics.py` (fixture demo: 1 verificada, 2 muertas, 1 con evidencia):
```text
MÉTRICAS DEL ENGAGEMENT demo (con denominadores)
========================================================================================
métrica                     | valor         | denominador
----------------------------------------------------------------------------------------
detección                   | 33.3% (1/3)   | VERIFIED / (VERIFIED+FAILED+GRAVEYARD+LOCKED)
falsos positivos            | 50.0% (1/2)   | GRAVEYARD con evidencia / GRAVEYARD (evidencia engañosa)
resurrección                | 0.0% (0/2)    | VERIFIED con firma nf / (VERIFIED+GRAVEYARD con firma nf)
cooldown activo             | 100.0% (2/2)  | negative_findings con cooldown_until futuro / total
puertas R16                 | 50.0% (1/2)   | (CONFIRMED+OPENED+INTEGRATED) / puertas totales
comandos/arista verificada  | 3.0 (3/1)     | filas commands_log / aristas VERIFIED
```
Regla de formato: TODA tasa lleva cifras (`33.3% (1/3)`); denominador 0 → «—» explícito, jamás una tasa inventada.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
`metrics.py --self-test` monta un fixture determinista (tempdir) con cifras conocidas y las verifica una a una:
- detección **50.0% (2/4)**: e1+e5 verificadas sobre 4 intentadas (VERIFIED+GRAVEYARD).
- falsos positivos **50.0% (1/2)**: solo e3 murió CON evidencia (`progress` + evidencia y luego 2x seca).
- resurrección **33.3% (1/3)**: e5 murió 2x (firma en `negative_findings`) y volvió con `verified`.
- cooldown **66.7% (2/3)**: el cooldown de e3 vencido a mano → 2 firmas activas de 3.
- puertas **60.0% (3/5)**: 3 CONFIRMED/OPENED/INTEGRATED de 5 totales.
- coste **1.5 (3/2)**: 3 filas `commands_log` / 2 aristas verificadas.
- denominador 0 → «—» en render y `None` en JSON (engagement vacío).
- fail-closed: DB ausente → rc=2; engagement inexistente → rc=2.
14/14 aserciones. Si el fixture diera otra cifra, el banco fallaría (oráculo: cifras esperadas, no «que no explote»).

## Gotchas/confusiones
1. **`attempted` ≠ total de aristas**: HYPOTHESIS/READY/OUT_OF_SCOPE aún no se intentaron — no entran al denominador de detección. Una arista READY nueva baja la tasa sin que nada empeore.
2. **Falso positivo no es «muerte»**: es muerte CON evidencia. e2 (seca 2x, sin evidencia) es un negative finding limpio, no un FP.
3. **Resurrección exige firma nf**: una arista verificada sin haber muerto antes NO cuenta como resucitada (el denominador solo incluye VERIFIED+GRAVEYARD con firma en `negative_findings`).
4. **Cooldown se mide contra el reloj UTC actual**: un engagement viejo puede tener cooldowns vencidos y dar 0% activo sin que nada falle.
5. **`commands_log` exige `mission_id`**: sin misiones registradas, el coste sale 0/N — no es «gratis», es «sin loggear».
6. **OUT_OF_SCOPE no es GRAVEYARD**: `scope_boundary` mata la arista a OUT_OF_SCOPE y no cuenta como FP ni como muerta en las métricas de graveyard (decisión de scope, no de evidencia).

## Historial versión (v1fecha qué-cambió-porqué)
- v1 (2026-12-24): creación. Cierra la carencia «métricas sin denominadores» del dictamen vs-ARTEX (eje 07): detección, FP, resurrección, cooldown, puertas R16 y coste por éxito, todo con cifras crudas. Fixture de 14 aserciones con cifras esperadas exactas. Puntero en `ops/reporting.md` y entrada en `bootstrap_portable.py`.
