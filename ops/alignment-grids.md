# ALIGNMENT GRIDS — cobertura ATT&CK / WSTG, reparto de esfuerzo y ROE formal

> **Qué es**: capa de ALINEAMIENTO (comunicación + completitud), no motor. No sustituye R1 (evidencia), R16/R17 (puertas/backlog) ni R39 (oráculos): los grids dicen *qué falta por tocar*, nunca *qué está demostrado*.
> **Origen**: huecos detectados contra `borghei/Claude-Skills/red-team-methodology.md` (2026-12-10): grid ATT&CK, checklist WSTG, reparto de esfuerzo por fase y ROE formal con prohibiciones + plan de re-test.
> **Cuándo se carga**: §D en FASE 0 (antes de cualquier comando activo). §A/§B se abren al cerrar cada ronda de FASE 2-4 y ANTES del reporte.

---

## §A — Grid de cobertura MITRE ATT&CK (v20.1)

Rellenar SOLO con evidencia de la corrida. Estados: `TOCADA` (técnica ejecutada, con salida) · `PARCIAL` (intento sin efecto, causa documentada) · `N-A` (no existe la superficie: justificar). **Táctica sin fila = gap declarado, nunca silencio.**

| # | Táctica | ID | Módulo/asset que la cubre | Estado | Evidencia / justificación |
|---|---|---|---|---|---|
| 1 | Reconnaissance | TA0043 | FASE 1 + `modules/intel-web.md` | | |
| 2 | Resource Development | TA0042 | `modules/red-ops-infra.md` (infra C2, receptores) | | |
| 3 | Initial Access | TA0001 | `modules/entry-points.md`, `modules/web-app.md` | | |
| 4 | Execution | TA0002 | `modules/privesc-linux-windows.md`, `modules/red-ops-infra.md` | | |
| 5 | Persistence | TA0003 | `modules/privesc-linux-windows.md` (tareas/servicios/cron) | | |
| 6 | Privilege Escalation | TA0004 | `modules/privesc-linux-windows.md` | | |
| 7 | Stealth (ex-Defense Evasion) | TA0005 | `modules/red-ops-infra.md` (evasión AMSI/ETW, proxys) | | |
| 8 | Defense Impairment (nueva v20.1) | TA0112 | `modules/red-ops-infra.md` (kill AV/EDR, desactivar logging) | | |
| 9 | Credential Access | TA0006 | `modules/ad-network.md`, `modules/web-app.md` | | |
| 10 | Discovery | TA0007 | FASE 4 (coordenadas) + `modules/ad-network.md` | | |
| 11 | Lateral Movement | TA0008 | `modules/ad-network.md`, `modules/red-ops-infra.md` | | |
| 12 | Collection | TA0009 | FASE 4 (ubicación de flags/datos) | | |
| 13 | Exfiltration | TA0010 | `modules/red-ops-infra.md` + `ops/opsec.md` | | |
| 14 | Impact | TA0040 | solo si el ROE lo permite (no destructivo por defecto) | | |

**Reglas**: (a) los IDs entran también en la ficha del reporte (`ops/reporting.md` §2); (b) `Impact` solo se marca `TOCADA` si hubo acción con efecto observable, no por "exploté algo"; (c) en lab sin AD/cloud las tácticas 8-11 pueden ser `N-A` — justificadas, no borradas.

---

## §B — Checklist OWASP WSTG (capítulos)

Obligatoria en todo objetivo web/API. Veredicto por capítulo: `PROBADO` (con evidencia y oráculo) · `SIN-HALLAZGO` (probado, negative finding) · `N-A` (justificar). **Un engagement web no se cierra con el capítulo en blanco.**

| Cap. | WSTG | Dónde viven las técnicas | Evidencia | Veredicto |
|---|---|---|---|---|
| INFO | Information Gathering | `modules/web-app.md` (enum, subdominios, fingerprint) | | |
| CONF | Configuration & Deploy | `modules/web-app.md` §QW-1a (WSTG-CONF-06/10/13/14, ASVS V13) | | |
| IDNT | Identity Management | `modules/web-app.md` (registro, enum de usuarios, provisioning) | | |
| ATHN | Authentication | `modules/web-app.md` + R36 (checklist obvios primero) | | |
| ATHZ | Authorization | `modules/web-app.md` + matriz authz (G15/R42) | | |
| SESS | Session Management | `modules/web-app.md` (cookies, JWT, fijación, logout) | | |
| INPV | Input Validation | `modules/web-app.md` (SQLi/XSS/LFI/SSRF/deserialización/CMDi) | | |
| ERRH | Error Handling | `modules/web-app.md` §QW-1b (WSTG-ERRH-01) — el error es oráculo | | |
| CRYP | Cryptography | `modules/web-app.md` (TLS, hashes, padding, secretos) | | |
| BUSL | Business Logic | `modules/web-app.md` (flujos, cupones, race de estado) | | |
| CLNT | Client-Side | `modules/gui-web-lane.md` (WSTG-CLNT-03/05/06/08/10/12/13/15/16/18/19) | | |
| APIT | API Testing | `modules/web-app.md` (esquema, authz por objeto, mass assignment) | | |

**Regla de cierre**: cada `PROBADO` crítico exige oráculo R39 + control negativo; cada `SIN-HALLAZGO` va al reporte como negative finding con la técnica exacta empleada (valor de cobertura).

---

## §C — Reparto de esfuerzo y timeboxes

Presupuesto relativo por fase. En **lab** manda R16/R17 (el reloj lo marca el backlog, no el porcentaje); en **engagement real** el porcentaje es contractual y se vigila con hitos.

| Fase | Real (referencia) | Lab (adaptado) | Timebox duro |
|---|---|---|---|
| 0 Planificación / ROE | 10-15 % | 5 % (con plantilla §D ya rellena) | 30 min |
| 1 Recon | 15-20 % | 20 % | según superficie; corte si no hay señal nueva ×2 rondas |
| Enrutado + backlog | — | 10 % (obligatorio R16/R17) | 15 min |
| 3 Explotación / foothold | 30-40 % | 40 % | ruta 🟠 15 min · ruta muerta = graveyard |
| 4 Post-explotación / pivot | 15-20 % | 25 % (aquí se gana el engagement) | hasta agotar alcance |
| 5 Reporte + limpieza + re-test | 10-15 % | (obligatorio igual) | — |

**Deriva permitida**: solo con causa escrita en el runlog ("el recon pasa del 20 % porque apareció X"). Sin causa = se corta y se vuelve al plan.

---

## §D — ROE formal (plantilla de pre-engagement)

Se rellena ANTES del primer paquete activo. En lab puede ir abreviada; en real, firmada.

| Elemento | Contenido |
|---|---|
| Alcance exacto | hosts / redes / apps / cuentas (IPs y URLs literales) |
| Fuera de alcance | subdominios de terceros, proveedores, entornos de backup, personas |
| Acciones autorizadas | recon, exploit, privesc, pivot, persistencia temporal, exfil simulada |
| Acciones prohibidas | ver lista de abajo |
| Ventana de pruebas | fechas + franjas horarias + zona |
| Contacto de emergencia | nombre, teléfono, canal (quién corta si algo cae) |
| Autorización legal | documento firmado / referencia contractual (ruta o ID) |
| Manejo de datos | dónde se guardan hallazgos y credenciales, retención y borrado |

**Prohibiciones por defecto** (se levantan solo por escrito):
- DoS / stress contra producción.
- Ingeniería social a personas que no consintieron.
- Pruebas físicas sin autorización explícita.
- Modificar o borrar datos de producción.
- Salirse del alcance (incluido "solo mirar" sistemas de terceros).
- Difundir hallazgos a partes no autorizadas.
- Persistencia que sobreviva al engagement sin acuerdo de limpieza.

**Cierre obligatorio**: toda cuenta/artefacto/persistencia creada se lista en el runlog y se revierte o se entrega documentada; el reporte incluye **plan de re-test** con fecha propuesta y criterio de paso.
