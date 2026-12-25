# KB-PORTSCAN-01 — Escaneo TCP acotado con scope R33
Estado: ⚠️ PARCIAL | Origen: observación de detección estocástica en firewall DROP | Última prueba: 2026-12-11

## ¿Cuándo? (señal-disparo exacta)
Un servicio TCP puede quedar oculto por pérdida o filtrado silencioso y un solo intento puede no bastar. El escáner incluido hace una pasada por cada puerto; el método multi-pasada de esta receta sigue UNVERIFIED(pendiente).

## Precondiciones verificables
- Engagement activo con el destino incluido en `scope_json`.
- El CLI comprueba R33 antes de resolver DNS o abrir sockets.
- Rango, concurrencia y base de alcance explícitos; no hay escaneo por defecto.
- Ventana y presupuesto de prueba autorizados.

## Ejecución exacta (argv tipado)
```powershell
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 start --name "Lab" --mode LAB --target <HOST>
python resources/scripts/portscan.py <HOST> --ports 1-65535 --workers 32 --db engagement.db --eng eng_01
```
El escáner actual realiza una pasada TCP. `--passes`, `--merge` y `--confirm-x10` no existen y no deben usarse. La estrategia de varias pasadas sigue UNVERIFIED(pendiente) de implementación y validación.

## Parser/salida esperada
Una línea `OPEN <puerto>` por puerto que aceptó la conexión y `DONE [<puertos>]` al terminar. Esto demuestra que la conexión TCP se estableció; no demuestra un handshake de aplicación ni una vulnerabilidad. Los resultados históricos `5060`/`8443` son observaciones previas, no una garantía reproducible del escáner actual.

## Prueba positiva (oráculo R39)
`python resources/scripts/portscan.py --self-test` encuentra un listener sintético en `127.0.0.1` y bloquea `192.0.2.1` antes de conectar. Valida el CLI y la compuerta local; no valida el comportamiento estocástico en objetivos remotos.

## Gotchas/confusiones
- `timeout` / `WSAEWOULDBLOCK` significa que no hubo respuesta antes del límite, no que el puerto esté cerrado.
- Un puerto TCP abierto solo acredita conectividad TCP.
- La detección con ≥3 pasadas y confirmación ×10 no está implementada ni probada con pérdida controlada.

## Historial versión
v2 (2026-12-11): CLI explícita, scope R33 fail-closed y auto-test de loopback; se retiraron flags que la implementación no soportaba.
