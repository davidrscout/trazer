# RECETAS EJECUTABLES COMPATIBLES (R48) — memoria de comandos PROBADOS, no de flags
> Nace de Kimi #B13 (PentestLLMAgent EKG-CG, IJCAI 2026): los comandos alucinados se matan con recetas versionadas
> tipadas (herramienta+semver+ruta fija+precondiciones+argv exacto+parser salida+PRUEBA POSITIVA con fecha), no con
> "memoria de flags". Reglas duras aquí (heredan R27 TOOL_SCHEMA_MISMATCH):
> 1. Una receta certifica COMPATIBILIDAD verificada, jamás explotabilidad ni éxito futuro.
> 2. Todo campo sin verificación propia lleva `UNVERIFIED(pendiente)` — nunca se rellena por memoria/intuición (R32).
> 3. Cada uso en engagement debe re-verificar la PRUEBA POSITIVA antes de confiar en la receta completa (entornos cambian).
> 4. Cuando una receta falla en campo: SE ACTUALIZA EN EL MISMO COMMIT del post-mortem (fork explícito vN+1, la vieja no se borra: queda como incompatible-en-contexto-X documentada).
> Índice: ver cada archivo. Candidatas a minar cuando haya evidencia en disco: mysql-proxy-rotation (lab-web-01/tools/*),
> receptor-browser-rules (redeye/receptor.py).

## Índice
| ID | Receta | Herramienta/núcleo | Origen combate | Última prueba positiva |
|---|---|---|---|---|
| KB-PKINIT-01 | PKINIT cert→TGT→FreeRDP interactiva vía WSL/Xvfb | FreeRDP 3.33 compilado fuente · gettgt(impacket) | Handler Insane | ✅ 2026-11-29 noche-Handler sesión estable t.ellis@SRV01 |
| KB-KRB-GOTCHA-01 | KDC_ERR_C_PRINCIPAL_UNKNOWN por SSPI cname-vacío (clientes nativos Win) | Diagnóstico Kerberos/Windows nativo | Handler Insane | ✅ causa-raíz matemáticamente acorralada |
| KB-KRB-GOTCHA-02 | KRB_ERR_RESPONSE_TOO_BIG frente a tickets ~9KB-PAC (MaxPacketSize=1 readonly arranque) | Diagnóstico Kerberos | Handler Insane adenda | ⚠️ causa-raíz sólida; remedios = hipótesis PENDIENTES verificar |
| KB-WIN-01 | Portscan TCP con rango explícito y gate R33 | Python `portscan.py` + scope SQLite | Unclaimed Medium | ⚠️ 2026-12-11 self-test loopback; sin validación estocástica remota |
| KB-WIN-02 | Cliente Telnet IAC-ready con marcador único y gate R33 | Python `telnet_client.py --probe/--login/--exec` | Meow Tier-0 | ⚠️ 2026-12-11 self-test loopback; alcance debe estar en DB |
| KB-SMB-01 | Lectura SMB2 BackupRequest con gate R33 y salida sin sobrescritura | Python `smb_backup_read.py` + dependencia smbprotocol | Unclaimed Medium | ⚠️ 2026-12-11 parser UNC; fixture SMB remoto pendiente |
| KB-GOTCHA-AV01 | Impacket/binarios bloqueados por Defender al instalar/ejecutar (OSError 22 / HRESULT 0xc0000142) | Patrón de decisión entorno-Windows | RedEye/Handler | ✅ regla-R7-manda-python-puro |
| KB-EXT4-01 | Parsear particiones ext4 desde Windows sin montar (WSL muerto/elevación negada) | Python puro `resources/scripts/read_ext4.py` (22395B · sha256 `2125971a…`) | Handler Insane | ✅ V3.1 — CLI parametrizada + self-test ext4 sintético SHA256 OK |
| KB-PORTSCAN-01 | Detección TCP estocástica bajo firewall DROP (k≥3 pasadas + confirmación ×10) | Diseño pendiente; el CLI actual hace una pasada | lab-voip-01 :8443/:5060 | ⚠️ Diseño no implementado; verificada solo la pasada TCP en loopback |
| KB-MEDICION-01 | Medir-lo-propio-antes-de-teorizar (`10035`/`rport` = artefacto-cliente, clase-H4) | Procedimiento + ejemplo socket `getsockname`/`select` | lab-voip-01 10035 + rport | ⚠️ PROCEDIMIENTO (empaquetado UNVERIFIED) — rport 5/5 2026-12-01 |
| KB-ROUTE-01 | Motor determinista de scoring v2, leases R24, graveyard 2x y backtracking R12 | Python sqlite3 `resources/scripts/route_rank.py` | Auditoría método→código | ✅ 2026-12-24 self-test 31 tablas + fórmula v2 (6.0 vs 1.5) |
| KB-SIGNAL-01 | Cruce automático Observaciones → `signals.md` (9 secciones) → siembra en `engagement.db` | Python stdlib `resources/scripts/signal_matcher.py` | Puente FASE 1→FASE 2 | ✅ 2026-12-11 106 señales indexadas + bonus +0.25 + graveyard |
| KB-RUNNER-01 | Controlador de ciclo en código (R17/R22/R33/R42, dedup `commands_log`, checkpoints SHA256) | Python sqlite3 `resources/scripts/engagement_runner.py` | Harness operativo 31 tablas | ✅ 2026-12-24 fallos provocados + recuperación en frío |
| KB-PASSAT1-01 | Banco estadístico `pass@1`, sellado inmutable de lotes y comparador R38 `vN vs vN+1` | Python sqlite3 `resources/scripts/passat1_eval.py` | FASE 1 `OBJECTIVE.md` | ✅ 2026-12-11 trigger R39 + mediana/IQR + guardia regresión |
| KB-GOV-01 | Gobernanza OPSEC (`credentials` refs, `tool_registry` R27, `approvals` R20/R26, `undo_log` SHA256 R30, `advisories` R37 y reporte R35) | Python sqlite3 `resources/scripts/governance_ledger.py` | Cierre 31/31 tablas SQLite | ✅ 2026-12-24 31 tablas + cadena undo tamper-detected + reporte R35 |
| KB-REGRESSION-01 | Arnés de regresión causal portable R38 (10 guardianes deterministas + 4 mutaciones de control negativo R39) | Python stdlib `resources/scripts/regression_harness.py` | Engine R38 portable en-repo | ✅ 2026-12-12 10/10 guardianes + 4/4 mutaciones cazadas |
| KB-SANITIZER-01 | Sanitización local anti-prompt-injection de outputs hostiles (bidi/ANSI/override + nonce + SHA256 R32) | Python stdlib `resources/scripts/output_sanitizer.py` | Autodefensa agéntica V4.0 | ✅ 2026-12-22 self-test clean/hostile + raw_sha256 intacto |
| KB-SESSION-01 | Gestor de sesiones interactivas persistentes (cmd/PowerShell/sh) con marcador split-token y sanitizer | Python stdlib `resources/scripts/session_manager.py` | Ejecución stateful V4.1 | ✅ 2026-12-22 self-test persistencia + exit_code + sanitizer |
| KB-HTTP-01 | Banco HTTP/HTTPS con gate RoE V4 en redirecciones, extracción JWT/cookies, sanitizer y diff triple-causal R39 | Python stdlib `resources/scripts/http_workbench.py` | Workbench HTTP V4.1 | ✅ 2026-12-22 loopback + redirect metadata bloqueado + diff R39 |
| KB-CAPSULE-01 | Cápsulas PoC reproducibles selladas SHA-256 con replay independiente R31, control negativo R39 y contra-evidencia | Python stdlib `resources/scripts/proof_capsule.py` | Verificación R31/R39 V4.1 | ✅ 2026-12-22 tamper detectado + replay positivo/negativo VERIFIED |
| KB-SRC-01 | Auditoría de código fuente tras el primer foothold (segundo bug: sinks, deserialización, races, SSRF interno, secretos) | Procedimiento grep/PoC (sin script propio) | Brecha HTB Insane/Pro Labs | ⚠️ PROCEDIMIENTO UNVERIFIED(pendiente) — primer engagement real |
| KB-SMUGGLE-01 | Secuencia fija de detección y explotación de desync (CL.TE/TE.CL/H2.CL/H2.TE/0.CL/tunnelling) | curl+nc (Burp Repeater para H2) + banco loopback `resources/scripts/smuggle_probe.py` | Corpus 2026 (PortSwigger advanced smuggling + WAFFLED) | ✅ 2026-12-24 P1+P2 certificadas (9 aserciones: robo contenido + control CL + timing mudo); P3–P7 campo |
| KB-SPAH-01 | Harvest estático de SPAs con shell vacía: chunks+manifest+lazy-imports → endpoints.txt/routes.txt sin cargar bundles | Python stdlib `resources/scripts/spa_harvest.py` | ARTEX api-recon armonizado | ✅ 2026-12-24 self-test loopback (3 endpoints + 2 rutas + lazy-import); primera cosecha real pendiente |
| KB-PATROL-01 | Cierre de ronda en un comando: obs → señal-match → rescore → backlog R17 → próxima acción + puertas R16 + graveyard + locks | Python stdlib `resources/scripts/patrol.py` (orquesta signal_matcher+route_rank) | Consolidación motores propios | ✅ 2026-12-24 self-test end-to-end (arista viva + muerta 2x + fail-closed rc=2) |
| KB-HEXB-01 | Corpus externo HexBrain: priors de programa (`history`), clases, bypasses de filtros y CVEs con check nuclei exacto antes de cazar | CLI stdlib `hexbrain.py` + `data/hexbrain.db` (clon externo, 15316 reportes H1 + 6358 CVEs + 1157 payloads) | Dataset público zWorldDz/hexbrainai | ✅ 2026-12-24 CLI real (history/check/find-bypasses + fail-closed rc=2); priors en campo pendientes |
| KB-METRICS-01 | Métricas de detección del grafo CON denominadores: tasa de detección, FP (muertes con evidencia), resurrección, cooldown, puertas R16 y coste por arista verificada | Python stdlib `resources/scripts/metrics.py` (lee engagement.db) | Brecha «el grafo explora pero no se mide» (ARTEX 07) | ✅ 2026-12-24 self-test 14 aserciones con cifras esperadas exactas + render real |
| KB-ARTG-01 | Guardia de ejecución de artefactos a nivel de comando: 5 señales con peso fijo (EGRESS/OPAQUE/DESTRUCTIVO/PRIVILEGIADO/ESCAPE) → decisión LOG/APPROVE/BLOCK antes de ejecutar lo que bajó el target | Python stdlib `resources/scripts/artifact_guard.py` (`--log` escribe en `decisions`) | Carencia «sandbox de ejecución de artefactos» (ARTEX 09, disciplina sin plataforma) | ✅ 2026-12-24 self-test 15 aserciones + renders reales en sandbox |
| KB-VECT-01 | Matriz de vectores de entrada: fingerprint → catálogo COMPLETO de vectores Known por servicio (prior desc) + estado de grafo por vector (LIBRE explícito si no hay arista) — «entrar en cualquier lado» mecánico | Python stdlib `resources/scripts/vector_matrix.py` (parsea `patterns-library/vectors.md`, 20 secciones / 109 vectores) | Petición «llevar al límite del hacking — entrar en cualquier puto lado» | ✅ 2026-12-24 self-test 18 aserciones + renders reales (modo grafo + fail-closed) |
| KB-PLATGOV-01 | Gobernanza de plataforma: RBAC de 7 roles (rejilla replicada de `server/rbac.go`, ámbito global/engagement con mínimo privilegio), regla de dos para A3/A4 (firmantes append-only, requester fuera) y ciclo de vida de laboratorio aislado (plano fail-closed + purga) — cierra las 3 confesiones H de ARTEX | Python stdlib `resources/scripts/platform_gov.py` (tablas W4 add-only: `actor_roles` · `approval_signatures` · `labs`, 28→31) | Confesiones H del gap-analysis de ARTEX (RBAC multi-rol · doble aprobador · lab lifecycle) | ✅ 2026-12-24 self-test 53 aserciones + uso real en DB VPS (migración lazy + ciclo de lab completo) |
| KB-BTF-01 | LFI→RCE completo en targets PHP con sink de inclusión: 12 técnicas + 7 métodos RCE (log-poisoning fallback beta.20, CVE-2024-2961 glibc iconv, CVE-2024-4577 PHP-CGI), OOB integrado sin infra extra, 14 tamper scripts contra filtros | BTteaLFI v3.0#beta.20 `bttealfi.py` (fila TR-BTF-01, instalada `htb-lab\tools\bin\BTteaLFI\v3.0-beta.20\`) | Evaluación repo tercero 2026-12-25 (vexscan CLEAN 0/100) | ✅ 2026-12-25 prueba positiva triple en lab LFI (lectura nonce + RCE `whoami` + php://filter) + 8 técnicas detectadas en 11 s + `--tamper` verificado + campo target.example.invalid |
| KB-CAZA-01 | MODO CAZA: sin target previo, el registro `targets.md` + vivabilidad real (DNS+TCP) + frescura eligen objetivo, registran la decisión (`TARGET_HUNT`) y arrancan sin preguntar | `target_hunt.py` (stdlib) + `resources/targets/targets.md` (10 filas sembradas: DGT ACTIVO + 9 COLA) | Episodio DGT run 27 — el target lo puso David a mano; patrón extraído de `/cve-hunt` TARGETS.md | ✅ 2026-12-25 pruebas T1-T4 (target.example.invalid VIVO #1 exit 0 + fila decisions PASS) + bug puerto-0 cazado |

## Estructura obligatoria de cada archivo de receta
```
# KB-ID — Nombre
Estado: ✅/⚠️/❌ | Origen-engagement | Fecha-prueba-positiva
## ¿Cuándo? (señal-disparo exacta una-línea)
## Precondiciones verificables
## Ejecución exacta (argv tipado completo, ruta fija, encoding/env vars)
## Parser/salida esperada (formato + ejemplo REAL pegado de logs)
## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39 fila correspondiente
## Gotchas/confusiones (CONFUSIONES minadas)
## Historial versión (v1fecha qué-cambió-porqué)
```
