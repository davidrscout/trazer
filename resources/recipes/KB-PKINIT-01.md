# KB-PKINIT-01 — PKINIT cert→TGT→FreeRDP interactiva estable vía WSL/Xvfb
Estado: ✅ combat-probada | Origen: **Handler (HTB Insane), noche 29-Nov** | Prueba positiva: sesión interactiva reproducible como `t.ellis@SRV01` cero-diálogos, canal RDP por certificado ESTABLE.

## ¿Cuándo? (señal-disparo)
Tienes un certificado de usuario (pfx/PEM con client-auth EKU) mapeado a una cuenta AD + un host Windows accesible por RDP (3389 reachable directo o vía túnel) y necesitas SESIÓN INTERACTIVA — no basta psexec/wmiexec.

## Precondiciones verificables
1. WSL Ubuntu disponible en host atacante con toolchain build (cmake ninja build-essential) — FreeRDP se compila FUENTE 3.33
2. Certificado emitido+mapeado confirmado: el TGT obtenido con él RESUELVE a la cuenta esperada (`klist` muestra cliente = usuario, NO solo el UPN del cert)
3. KDC alcanzable y **skew comprobado ANTES de tocar Kerberos** (KRB_AP_ERR_SKEW = reloj ≠ DC → compensación offset-aware NUNCA tocar reloj host R20)

## Ejecución exacta
```bash
# 0) UTF-8 SIEMPRE en todo python previo
export PYTHONIOENCODING=utf-8
# 1) TGT desde el certificado (impacket venv SIEMPRE vía venv\Scripts\python.exe)
~/htb-lab/tools/venv/bin/python gettgtpk.py -dc-ip <DC_IP> -cert-pfx <user.pfx> -passfile <dpapi-ref> <DOMAIN>/<USER> <USER.ccache>
export KRB5CCNAME=$(pwd)/<USER.ccache>
# 2) Verificación de identidad acoplada al cert (JAMÁS asumir: klist primero)
klist   # ← DEBE mostrar default principal = USER@DOMAIN
# 3) Compilar UNA VEZ FreeRDP 3.33 dentro de Ubuntu/WSL (no hay binario oficial con las flags necesarias)
#    cmake -GNinja -DWITH_X11=ON ... && ninja -j$(nproc)   [build real documentado redeye/tools/freerdp-src]
# 4) Sesión interactiva OCULTA sobre Xvfb (host humano no ve ventanas — R20)
Xvfb :99 -screen 0 1280x800x24 &
DISPLAY=:99 wlfreerdp /v:<HOST> /size:1200x760 /sec:nla /cert:ignore \
  /kerberos:+gss /dynamic-resolution /clipboard:off +themes
```
## Parser/salida esperada (ejemplo REAL de la noche)
```
[INFO] Accepted time difference of X seconds... / Connected to <HOST>:3389
VSInfo: XR1 frontend connected  → sesión 100% interactiva headless (screenshot vía `import`/`xwd` sobre $DISPLAY)
```
## Prueba positiva ESTA vez (oráculo R39 fila shell/acceso-obtenido)
Screenshot-en-Xvfb contiene el escritorio autenticado con `whoami`-visible ejecutado DENTRO de la sesión (=efecto externo ligado a MI acción). klist post-op muestra tickets FRESROS renewados.
## Gotchas/confusiones minadas (CONFUSIONES — tan valiosas como la cadena)
- ❌ NO intentes PKINIT con SSPI clientes nativos Windows → ver KB-KRB-GOTCHA-01 (cname-vacío = pain absoluto)
- ❌ NO peles contra GUI/X-en-Windows-host-humano: Xvfb oculto es LA solución respetuosa R20
- ✅ tickets ~9KB-PAC pueden romper negotiating → ver KB-KRB-GOTCHA-02 si aparece RESPONSE_TOO_BIG
- ⚠️ `-tcp` preference como posible workaround REQUEST_TOO_BIG queda HYPOTHESIS hasta verificar (KB-KRB-GOTCHA-02)

## Historial versión
v1(2026-11-29): nacida como CANAL-RDP-ESTABLE-y-reproducible tras barrera tecnológica >20h. Documenta la VICTORIA técnica doble-ruta-paralela del acta-Guardián-noche-Handler (piloto-H1-Linux/WSL ganó la carrera mientras H2 luchaba con Windows-nativo paralelo ignorándose mutuamente).
