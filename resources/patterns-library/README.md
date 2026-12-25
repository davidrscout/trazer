# PATTERNS-LIBRARY — README de uso

> Capa de patrones técnica-first del skill trazer. Todo el material proviene de fuentes públicas/retiradas; cero boxes activas. Minería estilo Minero-4 (chunks UTF-8, priors honestos en rangos).

## Orden de consulta (obligatorio)
1. **`signals.md`** — PRIMERO, tras cada recon (FASE1) y en R16: escaneo en <60s (o automático en código con `python resources/scripts/signal_matcher.py --obs "<hallazgos>" --seed-db`, ver `resources/recipes/KB-SIGNAL-01.md`); identificar 2-4 señales confirmadas.
1b. **`vectors.md`** — complemento INVERSO: la señal observada dispara el patrón; el SERVICIO DETECTADO dispara la lista COMPLETA de vectores Known rankeados por prior. Máquina: `python resources/scripts/vector_matrix.py --obs "<fingerprint>" [--db engagement.db --eng E]` (ver `resources/recipes/KB-VECT-01.md`). Garantía «entrar en cualquier lado»: ningún servicio se explora solo con los vectores que tienen señal — todos los suyos se enumeran y, con `--db`, cada uno queda VERIFIED/…/LIBRE explícito. Los priors se calibran con el corpus HexBrain (`hexbrain.py classes`).
2. **Stack específico** — según qué señales hicieron hit: `stacks/ad-fullchain.md` · `stacks/linux-services-privesc.md` · `stacks/web-app-stacks.md` · `stacks/federation-chat-integrations.md`. Leer el patrón completo (CADENA + ASSETS + REFS).
2b. **Frescos CVE por stack** — si el fingerprint es de la familia Noble/VoIP/OpenSSH/nginx/OpenSSL/Kamailio-OpenSIPS/Python-http.server: consultar `stacks-fresh/CVE-refresh_2026-12-06_stacks-telecom-voip-focused.md` (EXTERNAL_CLAIMs con ventana-vs-build y verificación ≤2min; jamás evidencia hasta prueba local). Señales aún sin fila propia: `senales-candidatas-backlog.md` (pendiente-del-operador, no promover solo).
3. **CONFUSIONES** — SIEMPRE leer la sección CONFUSIONES del patrón antes de comprometer tiempo en explotación. Ahí viven los falsos positivos caros (userenum≠cred, Relay≠capture, PKCE≠authn, xoxc≠xoxb).

## Integración con R16/R17 (sin duplicar reglas madre)
- El score base de R16 usa la fórmula v2 NORMALIZADA del PROMPT_MAESTRO (§SCORING): `score = ((Evidencia + Impacto) × (0.5 + Conf/2) × (1 + BackwardBonus)) / (1 + Coste + 0.5×Riesgo)` — el coste DIVIDE, no multiplica (fallo #9 corregido).
- La biblioteca aporta un **bonus de corroboración**: si existe patrón-casa en `signals.md` con prior ≥0.6 cuyas SEÑALES están efectivamente confirmadas en el recon actual → `score += 0.25` antes de la normalización/clamp [0,1].
- Priors <0.6 no otorgan bonus: evita inflar patrones nicho. Máximo UN bonus por cadena (no apilar). PRIOR es gate/corroboración, no término adicional del score.

## Regla ética
Solo material técnico-first público y retirado (docs oficiales, advisories, papers, labs retirados). Nunca referir boxes activas ni engagements vivos. Los ítems UNVERIFIED de los stacks se mantienen así hasta verificación local.

## Protocolo de actualización
1. Nuevos patrones entran SOLO post-mortem (engagement cerrado), nunca durante.
2. Formato Minero-4: escribir por chunks, UTF-8 nativo, español técnico limpio; si el texto degenera largo, cortar y reconstruir.
3. Anotar versión/fecha al añadir patrón; signals.md se regenera desde stacks (no editar durante un engagement).
4. Toda señal nueva debe trazarse a fuente pública verificable; dudoso → marcar UNVERIFIED o no entrar.

## GAPS PARA MINERÍA FUTURA (señales huérfanas / deuda detectada)
- Kafka Connect JAR/plugin.path y RabbitMQ shovel-dynamic: cadena marcada como path conceptual con refs parcialmente degradadas — re-minería necesaria antes de confiar.
- LibreOffice macro auto-exec en `--convert-to` permanece UNVERIFIED; flags UDF MySQL según versión ídem.
- `web-apps#node-serialize` wrapper solo mencionado ("si aparece ese paquete") — sin señal/cadena propia.
- WebSocket handshake-CSRF/cross-site hijacking vive solo en confusiones de `web-apps` — promover a fila de señal si reaparece.
- AJP/GhostCat aparece solo dentro de confusiones de Tomcat Manager — candidate a fila propia cuando se re-minere el stack web.
