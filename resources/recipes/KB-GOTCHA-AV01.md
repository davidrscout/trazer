# KB-GOTCHA-AV01 — Defender bloquea Impacket/binarios ofensivos (OSError 22 / HRESULT 0xc0000142): patrón-decisivo R7, NO pelea-con-el-AV
Estado: ✅ regla-rígida consolidada-multi-engagement | Origen: **RedEye/Handler (patrón-recurrente Windows-host)** — cableada en SKILL.md Windows-hard-limits

## ¿Cuándo? (señal-disparo)
Cualquier binario/herramienta-ofensiva nueva falla al instalar/ejecutar con OSError-22 / HRESULT-0xc0000142 / "program-blocked-by-policy" en host-Windows-atacante.

## Precondiciones verificables
1. Host atacante Windows con Defender/AV activo en modo-protección-real (no laboratorio-VM desactivada)
2. Diagnóstico-confirmado como bloqueo-AV del EVIDENCIA-mismo (mensaje-error característico OSError-22/HRESULT-0xc0000142"-"program-blocked-by-policy" — NO asumir AV sin ver el error R10)
3. Para opción-exclusión-limitada: acceso-elevación disponible host-atacante para Add-MpPreference PERO-solo-sobre-ruta-exacta-tools\bin\ documentada-trazable-jamás-genérica
4. Alternativa-python-puro considerada ANTES SIEMPRE (paso-2-primero es la regla no el plan-B: evaluar-viabilidad-por-asset-combat-probado-previo existente)

## Ejecución exacta (el patrón-decisión, no un comando)
```
1. DETECTA bloqueo-AV → NO retry-loop-en-mismo-path-inmediato
2. PRIMERA OPCIÓN: re-implementar en PYTHON PURO con raw-sockets/stdlib-cero-dependencias
   (assets en repo: portscan.py · telnet_client.py · smb_backup_read.py · read_ext4.py; UNVERIFIED(pendientes de promoción post-RedEye): krb.py · winrm.py)
3. SOLO SI python-puro no alcanza: binario-descargado a ~/htb-lab/tools/bin\
   + Add-MpPreference exclusión-limitada esa-ruta-exacta
   + FUENTE+FECHA+SHA documentadas en board/runlog (trazabilidad-suministro R32)
4. NUNCA: disable-defender-genérico-como-solución (regla-tatuada PM-preflight#4: allowlist-path-limited documentada lo correcto; host-humano decide)
```
## Parser/salida esperada
Herramienta funciona vía path-alternativo y el runlog registra QUÉ se excluyó/dónde/cómo-revertir.
## Prueba positiva ESTA vez (oráculo R39 fila herramienta-registrada-R27)
La herramienta registra ruta-fija+semver+SHA en tool_registry/board ANTES de confiar en ella y una corrida-positiva mínima demuestra funciona-en-contexto-real (no solo instalación).
## Gotchas/confusiones minadas
- ❌ pelea-con-AV = tiempo-perdido-garantizado-en-lab (lección-RedEye costó horas hasta tatuarse)
- ❌ exclusión-amplia-cieca-genérica-a-veces-botada-a-carpeta-dragones entera home-root=UNACCEPTABLE-anyway (host-del-operador es sagrado R20)
- ✅ assets-python-puros ya-nacen blindados contra esta gotcha-clase COMPLETA para siempre

## Historial versión
v1(2026-11 RedEye): OSError22/0xc0000142 documentados como patrón-no-accidente.
v2(2026-12-01 auditoría-Kimi-B14/#45 refuerzo-externo): patrón-elevado a decisión-formal-pasos-ordenados-anti-frustración-reflexiva-integrando R27 registro-de-herramientas.
