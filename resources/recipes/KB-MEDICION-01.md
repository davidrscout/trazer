# KB-MEDICION-01 — Medir-lo-propio-antes-de-teorizar (artefacto-cliente vs comportamiento-target)
Estado: ⚠️ PARCIAL | Origen: lab-voip-01 (`10035` + `rport`) 2026-12-01 | Fecha-última-prueba: 2026-12-01 (rport 5/5)

## ¿Cuándo? (señal-disparo exacta)
Un «contador raro» del respondedor o un código de socket ambiguo te tienta a teorizar sobre el enemigo (middlebox/NAT/estado-servidor) ANTES de medir tu propio lado.

## Precondiciones verificables
- Tienes acceso al cliente/scanner (código propio o log del socket).
- Puedes imprimir propiedades propias: `getsockname()`, `select()`-timeout, nonce/seq local.

## Ejecución exacta (argv tipado)
```
# 1) Cliente Windows que NO cierre el socket antes del select-timeout:
s = socket(); s.setblocking(False); s.connect_ex(addr); select.select([s], [], [], t)
#    Clasificar: ECONNREFUSED => cerrado | WSAEWOULDBLOCK(10035)/timeout => no-answer/drop
# 2) Antes de atribuir un contador al responder, imprime y compara la propiedad propia:
print(s.getsockname())   # cruzar con el valor "raro" observado
```

## Parser/salida esperada
Firma `10035` sobre patrón DROP ⇒ `no-answer` (NO «cerrado»). `rport` observado == `getsockname()` propio ⇒ el contador ERA tú. Ejemplo REAL: `60245→60245 … 60252→60252` (5/5) en lab-voip-01 (RUNLOG ACTA-t S2).

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
El valor «raro» colapsa al compararlo con la propiedad-propia medida; el control-negativo (un middlebox real que SÍ inserta `rport`/`received`) NO colapsa.

## Gotchas/confusiones (CONFUSIONES minadas)
- `ECONNREFUSED` (RST real) SÍ es «cerrado»; `10035`/timeout sólo es «no-answer» (SC-04).
- Dependiente de OS: en Linux el equivalente es `EINPROGRESS` + `select` (no `10035`).
- Una inferencia previa puede envejecer (ACTA-j afirmó «rport nunca coincide» → refutado en ACTA-t): re-medir, no citar (SC-06, clase-H4).
- ⚠️ UNVERIFIED(pendiente): no hay envoltorio ejecutable único empaquetado; hoy es procedimiento + código de ejemplo.

## Historial versión
v1 (2026-12-01): nacida de SC-04/SC-06 (experiment-log ACTA-2026-12-01j L327 · ACTA-t S2).
