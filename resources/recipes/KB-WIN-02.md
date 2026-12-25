# KB-WIN-02 — Cliente Telnet IAC-ready con marcadores fin-de-comando únicos
Estado: ✅ combat-probada | Origen: **Meow Tier-0 (nace el asset)** — `resources/scripts/telnet_client.py` (--probe/--login/--exec)

## ¿Cuándo? (señal-disparo)
Puerto 23/tcp abierto. Windows NO trae telnet.exe por defecto (dism /Online /Enable-Feature /FeatureName:TelnetClient O este cliente Python — R7 manda).

## Precondiciones
1. Python puro stdlib (socket + threading mínimos) — cero dependencias = cero AV-friction (KB-GOTCHA-AV01)
2. Saber qué protocolo IAC espera tu objetivo HASTA el eco-retardado

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/telnet_client.py --self-test
python resources/scripts/telnet_client.py <host-en-scope> 23 --probe --db engagement.db --eng eng_01
python resources/scripts/telnet_client.py <host-en-scope> 23 --login --user <usuario> --db engagement.db --eng eng_01
python resources/scripts/telnet_client.py <host-en-scope> 23 --exec --user <usuario> --cmd "id" --db engagement.db --eng eng_01
```
## Parser/salida esperada + LA gotcha-mayor del PTY-remoto-telnet-via-python
El marcador de fin de comando PUEDE COLISIONAR con el eco retardado → si envías el token literal unido, lees el eco del comando como cierre prematuro. Solución implementada y verificada en `--self-test`: **`printf '%s%s\n' '<parte_A>' '<parte_B>'`** para que el token unido solo exista en la salida ejecutada, nunca en el eco PTY:
```
TELNET-IAC OK (WILL TTYPE / DONT resto)
TELNET-SPLIT-MARKER OK (inmune a eco PTY retardado)
SELF-TEST PASS (loopback IAC + login + split-token command output)
```
## Prueba positiva ESTA vez (oráculo R39 fila access/exec-obtenido)
`--exec id; echo <nonce>` responde `uid=...(root)...` CON el nonce visible en stdout (= sesión viva-leída-hasta-token, no eco-prehistórico).
## Gotchas/confusiones minadas
- ❌ Asumir "sin password" al ver login-success-prompt sin preguntar: Meow pedía login-root SIN pass pero OBJETIVOS DIFERENTES varían — probar-explicito-y-verificar-con-exec no confiar-en-banner-solo
- ⚠️ Telnet básico tráfico EN CLARO: credenciales visibles en wire propio — recuerda esto si importan OPSEC/P\caps
## Historial versión
v1(2026-11): nacida en HTB-Meow-raíz ciega-pura completada tier0-primera-cega-completa-del-proyecto
