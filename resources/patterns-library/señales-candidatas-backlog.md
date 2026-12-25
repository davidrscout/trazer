# SEÑALES-CANDIDATAS-BACKLOG — descubiertas en auditoría PERFECTO 2026-12-06c

> **Estado: NINGUNA promovida.** Por orden expresa y regla eterna, estas filas esperan decisión del operador antes de entrar a `signals.md` como señal con prior (no-autopromoción). Cada una nace de evidencia propia con cita archivo:línea; cuando se promueva, su prior se recalcula contra la evidencia-alcanzada, no contra la memoria.
> Criterio de entrada futuro: señales observadas ≥2 veces o una vez con medición numérica repetible. Las de una sola anécdota quedan marcadas `n=1` y no obtienen prior hasta segunda corroboración.
> Zonas donde irían (secciones de `signals.md`): §1 puertos, §3 respuestas HTTP, §5 FS/permisos, §6 AD, §9 compuestas.

| ID | Señal observada (evidencia) | Patrón/gesto esperado | Destino § | n | Notas anti-FP |
|---|---|---|---|---|---|
| SC-01 | Login con lock **GLOBAL por IP** medido: 6ª petición fallida bloquea; usuario TESTIGO inexistente también `?bloqueado=1`; XFF no cuenta; bloqueados no consumen credencial (`lab-web-01/runlog.md` L53/L69/L96) | estado-lock como variable dominante; poller + ventana libre; NUNCA clasificar BLOQ como rechazo | §9 (ya existe compuesta discriminador; falta fila de MODELO) | 1 real extensa | Guardián T3-G10 ya lo protege; falta prior explícito en biblioteca |
| SC-02 | 429 compartido login+register/IP; micro-reintentos alimentan contador; pausa silenciosa total 15m15s lo vacía (experiment-log ACTA-2026-12-01i L300; ACTA h #2) | stop-muerto-total silencioso ≥15m ante primer 429; micro-reintentos prohibidos | §3 / §9 | 2 | Distinguir 429 de lock: mismo cubo declarado |
| SC-03 | Detección TCP estocástica bajo firewall DROP: P~0.4/intento por puerto ABIERTO; single-pass pierde 8443/5060 (experiment-log ACTA-2026-12-01j L327; RUNLOG portscan v1-v4rev + verify ×10) | k≥3 pasadas merge + confirmación ×10 solo-hits; jamás reportar rango entero sin revalidar conocidos | §1 | 2 (8443, 5060) | Medición con params distintos; no confundir con puerto cerrado |
| SC-04 | `connect_ex`+close mata connects pendientes: firma WSAEWOULDBLOCK 10035 = no-answer, drop-vs-closed indistinguible a TCP puro (ACTA-2026-12-01j L327) | 10035 sobre patrón drop = sin señal, NO "cerrado" | §1 | 1 | Dependiente de Windows/WSA; marcado n=1 |
| SC-05 | crt.sh devuelve `[]` contra infra fresca teniendo SCTs embebidos emitidos; 3 reincidencias (acta-l E4 L350, acta-m L433, acta-t implícita) | fuga DNS-manual/handshake propio > índices públicos hasta calentar espejos; reintento con URL canónica | §1/§3 | 3 | No concluir "no hay certs" por CT |
| SC-06 | Misterio-cantidad (rport histórico ~49k-65k) era el PUERTO EFÍMERO PROPIO `getsockname()` preservado por conntrack; el sniffer no lo logueaba (RUNLOG ACTA-t S2, netlog_sip_paquetee) | todo "contador raro" del respondedor primero se contrasta contra propiedad propia medida | §9 (compuesta metodológica) | 1 | Clase H4 artifact-propio; guards ya en R5/R10, falta señal |
| SC-07 | `withdraw` purga media+fotos server-side pese a copy-UI "conservarás datos y fotografías"; media-sha → 404 (experiment-log ACTA-2026-12-01u L652) | prueba mínima: hash de media antes/después de withdraw + copy literal UI | §3 | 1 | No generalizar a todo CMS; verificar copy |
| SC-08 | Server header con `~cs` + suma checksum = paquete stock Ubuntu universe congelado; "fachada casera" era distro pura (acta-m L398-402) | no adjudicar arquitectura por rareza de banner; decodificar build-tag primero | §2 | 1 | Stock ≠ parcheado: universe puede no tener SRUs jamás |
| SC-09 | Unicidad email: casefold SÍ, dots NO → cuentas paralelas mismo buzón real (acta-i G2 L304) | checklist normalización-email-vs-provider (dots/casefold) | §3 | 1 | Vector UX/reset, no bypass-auth |
| SC-10 | App sin ningún flujo email user-reachable (grep bundle: sin reset/forgot; register da sesión inmediata) (acta-m L442) | verificar features-email por grep antes de presupuestar pruebas de correo | §3 | 1 | Revalidar por versión |
| SC-11 | Endpoint profile-edit localizado OFFLINE en bundle ANTES de gastar auth-call (R51 §procedimiento 2; acta-N51 L507) | remediación/edición de identidad se verifica en bundle primero, cero presupuesto | §9 | 2 | Ya en R51; falta fila-signal reutilizable |
| SC-12 | `route`/`lead.route` diseñado en JSON nunca poblado; pista de arquitectura por campo muerto (ACTA-2026-12-01P L539) | campo diseñado-null-total = feature no cableada, no dato oculto | §3 | 1 | Solo lectura |

## Promoción futura (cuando el operador diga SÍ)
1. Elegir fila → redactar en `signals.md` con prior honesto y CONFUSIONES.
2. Añadir a `stacks/*` la cadena si aplica (y a `stacks-fresh` si es CVE).
3. Un guardián en `run_eval.py` si la señal es de clase-regresión (patrón G10/G11).
4. Marcar aquí `PROMOVIDA → signals.md:<sección> línea` sin borrar la fila.

*Registro creado por acta PERFECTO 2026-12-06c. Cero promociones.*
