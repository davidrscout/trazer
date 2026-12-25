# KB-KRB-GOTCHA-02 — KRB_ERR_RESPONSE_TOO_BIG frente a tickets ~9KB-PAC (campo MaxPacketSize=1 solo-leído-en-arranque)
Estado: ⚠️ CAUSA-RAÍZ sólida ✅ | REMEDIOS = HIPÓTESIS PENDIENTES-VERIFICAR ❌ (R27: PROHIBIDO inventar flags "seguro que existen")
Origen: **Handler Insane adenda 06:4x — hallazgo técnico estelar del tercer-fantasma** en plena campanada-cierre.

## ¿Cuándo? (señal-disparo)
Kerberos funciona con tickets normales pero tickets GRANDES (~9KB con PAC denso estilo `t.ellis`) explotan con `KRB_ERR_RESPONSE_TOO_BIG` aunque los paquetes se re-negocian a TCP.

## Precondiciones verificables de la causa-raíz
1. Síntoma EXACTO: tickets normales funcionan; SOLO tickets ~9KB-PAC explotan con RESPONSE_TOO_BIG (no un error genérico-de-kerberos)
2. Wire-evidencia propia del AS-REQ fallido capturada (R5/R32: sin-wiretrace-own NO declarar esta gotcha como confirmada-en-este-contexto)
3. Hipótesis-remedios marcadas H() = HAN DE VERIFICARSE una-a-una cambiando UN solo factor entre intentos con wiretrace-intermedio (jamás cambiar-todo-a-la-vez y no-saber-qué-arregló)

## Causa-raíz documentada (evidencia)
1. Campo **MaxPacketSize=1 es SOLO-leído-en-arranque** del proceso/daemon: cambiarlo en runtime NO tiene efecto
2. Con MaxPacketSize=1 el KDC intenta UDP puro → tickets 9KB no caben → RESPONSE_TOO_BIG aunque el cliente pedía TCP

## Remedios = SOLO HIPÓTESIS (ninguna verificada — VERIFICAR ANTES DE PROMOCIONAR y actualizar esta receta en el mismo commit de la verificación)
- H(1) relanzar herramienta/proceso CON flag-tcp/explicita desde su arranque inicial para que MaxPacketSize se lea >1472 bytes en frío
- H(2) reduce-PAC userpatrón-cuenta-mapa (cuenta con menos grupos SID/patrones si controlable)
- H(3) kdc-restart-si-es-propio-lab
## Prueba positiva ESTA vez (oráculo R39)
Wire-trace muestra AS-REQ → KDC over TCP 1500+ frames sin RESPONSE_TOO_BIG; mismo intento con arranque-en-frío post-fix confirma determinismo.
## Gotchas/confusiones minadas
- ❌ JAMÁS tocar MaxPacketSize en la máquina-HUMANA (host atacante = R20 sagrado; kerberos-skew igual: offset-aware JAMÁS reloj-del-host)
- ❌ CAMBIAR-flag-de-la-herramienta en runtime inmediato "por si acaso" — probablemente ya-no-op leído solo-una-vez: verificar wire, no el flag-setting-call
- ⚠️ NO confundir con KRB_AP_ERR_SKEW (reloj) ni KB-KRB-GOTCHA-01 (cname-vacío): tres gotchas-kerberos DIFERENTES same-session posiblemente simultáneos; diagnóstico-one-by-one con wiretrace entre cada cambio (R5)

## Historial versión
v1(2026-11-29): causa-raíz número-dos descubierta por tercer-piloto-paralelo-secret0 al final de la noche. Honestidad completa: SI BIEN la causa-raíz quedó matemáticamente cimentada, LOS REMEDIOS SIGUEN SIN VERIFICARSE — caso-ejemplo RECORDED-AS-COMMITTED-CANDIDATE pero-receipt-still-pending: así trabaja la verdad aquí (R32 UNVERIFIED-label hasta prueba).
