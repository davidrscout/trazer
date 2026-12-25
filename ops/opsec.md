# OPSEC — Operaciones silenciosas y seguridad del engagement

## Regla de contexto

Primero identifica SIEMPRE el contexto (FASE 0):
- **Lab/CTF**: OPSEC relajado, velocidad máxima permitida.
- **Engagement real**: TODO lo de esta página aplica por defecto salvo acuerdo expreso con el usuario.

## Higiene operativa en engagements reales

1. **Rate limiting**: escaneos a ≤200-400 pps (`nmap --max-rate`, ffuf `-rate`), hydra/john con hilos bajos. Un WAF/EPP quemado arruina la prueba y el día.
2. **Ventanas acordadas**: confirma si hay horario permitido; respétalo.
3. **Sin impacto destructivo**: nada que pare servicios (DoS solo con permiso), no borrar logs, no tocar datos personales más allá de la muestra mínima para demostrar acceso.
4. **Exfiltración SIMULADA**: demostrar que se puede (un archivo dummy de 1KB) es suficiente; nunca exfiltrar PII real fuera del entorno.
5. **C2 e infraestructura**: shell listeners desde la IP acordada del usuario; nunca infraestructura propia sin autorización.
6. **Persistencia**: crearla solo si está dentro del ROE; si se crea, documentar paso a paso para revertirla y eliminarla al final.
7. **Cero trazas cripto**: al terminar, revertir cambios enumerados en el registro (usuarios creados, tareas programadas, archivos subidos) — listar todo esto en el reporte final.

## Evasión técnica básica (con criterio)

- Herramientas "loud" (nmap -sX, masscan) → sustituir por batería selectiva por puerto.
- Antes de dumping pesado con herramientas populares en Windows (mimikatz etc.), considerar ediciones compatibles con AMSI/ETW o reemplazos nativos PowerShell.
- Logs: saber lo que generas (auth logs con cada intento fallido). Con R15 al 100% no hay brute ni spray: los intentos vienen de enumeración verificada, lo que minimiza bloqueos de paso (OPSEC). de cuenta:
```powershell
# una contraseña contra muchos usuarios:
nxc smb DC01 -u users.txt -p 'PasswordDeInvierno2026!' --continue-on-success
```
- Coerción/relay (PetitPotam style) mucho menos ruidoso que exploits tradicionales contra Kerberos.
- **Tu propia huella también es señal**: el SIEM/EDR del objetivo ve tu cadencia de peticiones, tus User-Agents de herramienta y tus IPs de origen igual que ve al atacante real. En engagements con SOC maduro: cadencia irregular, User-Agents variados (no todos de la misma herramienta) y fuentes/ventanas acordadas. La firma del operador se detecta igual que la del objetivo — minar la huella es OPSEC, no cortesía.

### Anonimato y huella HTTP (flags verificados en el arsenal)

- **UA rotado por herramienta, no firma única**: `--random-agent` (BTteaLFI/sqlmap) o listas de UA en curl/ffuf. Si TODAS las peticiones llevan la misma firma de herramienta, el SOC correlaciona aunque cambies de IP.
- **Ruta verificada, no supuesta**: patrón `--check-tor` / `--proxy-file` (round-robin de proxies, KB-BTF-01): antes de fiarte de un resultado obtenido anonimizado, VERIFICAR la salida real que ve el target (IP/UA de salida). Anonimato sin verificación es anonimato ficticio.
- **Medir antes que anonimizar**: la tolerancia al fingerprint varía por target. Evidencia 25-dic-2026: target.example.invalid — sitio con Cloudflare Turnstile — respondió 200 a urllib pelado SIN User-Agent y sin challenge en `/api/serve.php`. Regla: fingerprint primero (bypass-matrix B0); anonimizar cuando la señal lo pida (403/challenge/throttle/geoblock), no por defecto.

## Registro de evidencia (obligatorio)

Todo hallazgo anota inmediatamente:

| Timestamp | Objetivo | Acción/Herramienta | Resultado crítico (output) | Siguiente paso |
|---|---|---|---|---|

Este registro ES tu base de datos de engagement: alimenta cred-cache, cadenas, negative findings, reporte final.

## Guardia de ejecución de artefactos (antes de ejecutar lo que bajó el target)

Cuando el target entrega un artefacto (binario ELF/PE, `sh -c`, script que escribe él mismo) o un comando generado en cadena (`curl | sh`, base64-decode → ejecutar), pasa el argv por el guardia ANTES de ejecutarlo:

```bash
python -B resources/scripts/artifact_guard.py --sandbox <dir> [--log --db engagement.db --eng <ENG>] -- cmd [args...]
```

Clasifica 5 señales con peso fijo (EGRESS/OPAQUE/DESTRUCTIVO/PRIVILEGIADO/ESCAPE) y decide LOG (rc=0) / APPROVE (rc=1, necesita un sí) / BLOCK (rc=2). `--approved` promueve y queda registrado; `--log` escribe la decisión en `decisions` (trazabilidad R1/R30 sin plataforma). Receta completa: `resources/recipes/KB-ARTG-01.md`.
