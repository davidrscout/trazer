# DEPURACIÓN CAUSA-RAÍZ Y CRITERIO DE CIERRE VERIFICADO

> Módulo operativo integrado en `trazer` (fusiona las disciplinas de depuración causa-raíz y cierre verificado en un único contrato autocontenido, sin dependencias de skills externas). Aplica cada vez que falla un script/sonda/PoC (R5/R10/R27) y antes de dar por cerrado cualquier hallazgo, script o entrega (R1/R21/R32/R39).

---

## Parte 1 — Depuración causa-raíz (8 pasos, cero parches a ciegas)

**Regla de oro:** no cambies código ni pivotes a ciegas hasta poder escribir la **causa con evidencia** (`fichero:línea` o `comando` + valor real observado frente al esperado).

Tú ejecutas el bucle completo (`reproducir → leer → investigar → arreglar → verificar`). No le pidas al operador que ejecute comandos o te pegue errores que puedes ejecutar tú dentro del alcance.

### Los 8 pasos en orden

1. **Reproducir:** consigue **un** comando mínimo que reproduzca el fallo y guarda la salida completa. Si no reproduce, compara entorno, entrada, versión y orden de ejecución hasta reproducirlo.
2. **Leer el error entero:** lee el traceback de abajo arriba; abajo está dónde explotó, no dónde nació el fallo. Anota tipo de error, mensaje literal y el primer marco de código propio (lee la función completa, no una sola línea). Empieza siempre por el primer error.
3. **Rastrear hacia atrás hasta el origen:** pregúntate quién creó el valor malo y en qué frontera cambió. Revisa los sospechosos habituales: `None`/vacío, tipo distinto (`bytes` vs `str`, `int` vs `str`), off-by-one, encoding (`UTF-8` vs `cp1252`), separadores/CRLF, estado viejo en caché o DB, variable de entorno o firma real de la API/CLI (compruébala en el código o con `--help`; nunca la supongas).
4. **Hipótesis y comprobación barata:** escribe 1–3 hipótesis ordenadas por probabilidad y una prueba barata para cada una en las fronteras (entradas/salidas). Marca cualquier log temporal con `DEBUG-TMP` para retirarlo al acabar.
5. **Causa demostrada:** antes de tocar nada, escribe una línea cerrada:
   `Causa: <ruta:línea o endpoint> — <qué ocurre> — evidencia: valor observado X cuando se esperaba Y.`
6. **Arreglo mínimo en el origen:** corrige donde nace el problema, no donde explota. Busca el mismo patrón en el resto del código y corrige los hermanos. Prohibido silenciar con `try/except: pass`, valores por defecto que esconden el fallo, `# type: ignore` o desactivar tests.
7. **Verificar:** re-ejecuta el comando del paso 1, pasa lint/compilación (`py_compile`, `doctrine_lint.py`, tests), retira toda traza `DEBUG-TMP` y añade test de regresión si el fallo pertenece a un script del arsenal.
8. **Informar en 5 líneas:** `Síntoma` · `Causa (evidencia)` · `Arreglo` · `Verificación (comandos + resultado)` · `Pendiente (o "nada")`.

### Límites del bucle y prevención al escribir scripts
- **Tope de 3 intentos:** si llevas 3 intentos fallidos con la misma idea, para, relee la traza completa y amplía el rastreo (no insistas en variantes de lo mismo).
- **Al escribir código nuevo (PoCs, parsers, clientes):** pasos pequeños, compilar/ejecutar tras cada cambio, nunca inventar flags/APIs, validar fronteras (inputs, respuestas HTTP, env vars) fallando con mensaje claro que indique qué valor llegó.

---

## Parte 2 — Criterio de cierre verificado (cero «debería ir»)

Un script, hallazgo, cadena de ataque o informe **no está terminado cuando acabas tu plan: está terminado cuando lo has visto funcionar de verdad en la versión final**.

1. **Verificación real en la versión final:** todo lo que afirmas haber conseguido o arreglado debe haberse ejecutado tras el último cambio. Si editaste algo después de probar, eso ya no está probado.
2. **Doble pasada + fallo provocado:** prueba exactamente como se va a usar, **dos veces seguidas**, y provoca deliberadamente al menos un fallo real (control negativo R39, destino fuera de alcance R33, entrada malformada, credencial inválida o archivo inexistente) para confirmar que falla cerrado y deja constancia clara.
3. **Auto-auditoría antes de responder:** hazte la pregunta «¿qué fallaría o qué me faltaría si el operador usara esto ahora mismo?» y cierra todo lo que salga **antes** de entregar.
4. **Honestidad frontal (R32):**
   - Prohibido cerrar con listas de «quedaría por…» que podías haber hecho tú, ni pasarle el trabajo al operador con «si falla me dices».
   - Prohibido presumir («está perfecto», «impecable»): reporta hechos, comandos ejecutados y evidencias concretas.
   - Si existe un bloqueo real que solo el operador puede resolver (una clave, una aprobación A3/A4, un objetivo fuera de alcance o una decisión de negocio), deja todo lo demás cerrado y dilo **en la primera línea**, nunca escondido al final.
