# KB-KRB-GOTCHA-01 — KDC_ERR_C_PRINCIPAL_UNKNOWN: SSPI manda cname VACÍO (clientes Kerberos nativos Windows)
Estado: ✅ causa-raíz matemáticamente acorralada y VALIDADA contra API real | Origen: **Handler Insane (noche 29-Nov → 07:08, hora-python-forense del guardián)** — explica "media noche previa de dolor místico"

## ¿Cuándo? (señal-disparo)
PKINIT con certificado válido desde código/herramienta NATIVA Windows (SEC_WINNT_AUTH_IDENTITY_EX2 + KERB_CERTIFICATE_LOGON, .NET/SSPI/`cmdkey`-style flows) devuelve `KDC_ERR_C_PRINCIPAL_UNKNOWN` aunque el cert y la cuenta son 100% correctos.

## Precondiciones verificadas de la causa-raíz (evidencia propia, deducida experimentalmente contra la API real)
1. **El campo cname viaja VACÍO en el AS-REQ** cuando el path SSPI-nativo construye KERB_CERTIFICATE_LOGON desde cero sin poblar todos los sub-campos
2. El KDC contesta `KDC_ERR_C_PRINCIPAL_UNKNOWN` (unknown-principal por cname vacío ≠ "cert malo" ni "usuario no existe")
3. **Rubeus SÍ funciona sobre los mismos certificados** → comparativa-duo (R2): Rubeus POBLA el cname correctamente → el delta exacto entre ambos paths ES el campo cname

## Ejecución/diagnóstico exacto
```
SÍNTOMA  clientes nativos SSPI/.NET custom        → KDC_ERR_C_PRINCIPAL_UNKNOWN
CONTROL misma cuenta+mismo cert vía Rubeus auth    → TGT emitido OK   ← control negativo R39
CONCLUSIÓN deltacname: NO es el cert, NO es la cuenta, NO es el DC — es el constructor del AS-REQ
```
## Parser/salida esperada
Wireshark/krb-parser sobre tu propio tráfico AS-REQ: cname = ""/NULL en el paquete que falla vs cname=<user> en el de Rubeus.
## Prueba positiva ESTA vez (oráculo R39 fila access-obtenido)
Tu herramienta/biblioteca construye `KERB_CERTIFICATE_LOGON` y el paquete resultante muestra cname≠"" EN WIRE (captura) Y el KDC responde con AS-REP real (no error) desde sesión fresca.
## Gotchas/confusiones minadas (CONFUSIONES)
- ❌ NO cambies el certificado/su formato/el UPN/cuenta/rehaces-pfx como respuesta reflexiva al error: 95% de las veces es ESTO. Gasta un wiretrace ANTES (R5 depurar-con-evidencia)
- ❌ NO asumas "Kerberos nativo no soporta esto": Rubeus+nuestro-Python-vía-WSL funcionan
- ✅ Estructura SEC_WINNT_AUTH_IDENTITY_EX2 + KERB_CERTIFICATE_LOGON completa CON layout deducido-experimentalmente VALIDANDO contra la API REAL quedó documentada Handler-night piloto-H2-gabby: base-arsenal permanente

## Historial versión
v1(2026-11-29): nacida tras horas-acorralando-matemáticamente-al-enemigo-interno-nativo. LECCIÓN ARQUITECTÓNICA: cliente-nativo-Windows ≠ biblioteca-Kerberos-correcta; SIEMPRE comparar-dos-herramientas-divergentes-sobre-el-mismo-elemento antes de culpar al material cripto (R31 anti-oráculo-compartido en versión práctica de debugging).
