# KB-WIN-01 — Portscan TCP acotado cuando Nmap se queda mudo en Windows
Estado: ⚠️ PARCIAL | Origen: HTB Unclaimed | Revisión de CLI/scope: 2026-12-11

## ¿Cuándo? (señal-disparo)
Un scan TCP autorizado no produce salida y el operador decide cambiar a un scan por sockets con concurrencia acotada.

## Precondiciones verificables
1. Python 3.x disponible.
2. Engagement activo y destino incluido en el scope local (R33).
3. Rango de puertos elegido y ventana autorizada.

## Ejecución exacta
```powershell
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 start --name "Lab" --mode LAB --target <target_ip>
python resources/scripts/portscan.py <target_ip> --ports 1-65535 --workers 32 --db engagement.db --eng eng_01
```
`--ports` es obligatorio. Máximo 128 workers; valor por defecto 32. El scope se valida antes de resolver DNS o abrir sockets.

## Parser/salida esperada
`OPEN <puerto>` por cada conexión TCP establecida y `DONE [...]` al terminar. Un puerto abierto no identifica por sí solo un servicio; confirma el protocolo por un método separado dentro del scope.

## Prueba positiva (oráculo R39)
`python resources/scripts/portscan.py --self-test` detecta un listener de loopback y demuestra el rechazo de un host fuera de alcance antes de conectar. No reproduce el bloqueo de Nmap ni demuestra rendimiento en un engagement.

## Gotchas/confusiones
- Nmap colgado y portscan lento son fallos distintos; compara el timeout, pérdida y rango antes de atribuir causa.
- `--ports 1-65535` puede tardar y generar muchas conexiones; limita puertos/ventana según el engagement.
- La receta no valida la detección estocástica multi-pasada de `KB-PORTSCAN-01`.

## Historial versión
v2 (2026-12-11): se sustituyó el CLI posicional obsoleto por el CLI actual y se documentó el gate R33.
