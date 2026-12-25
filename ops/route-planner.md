# ROUTE PLANNER — Puertas antes que llaves (doctrina anti-búsqueda-especulativa)

> Nace tras autopsia de engagements reales. El fallo sistémico detectado NO fue ejecución sino DETECCIÓN DE RUTAS: quemar rondas cazando una llave (credencial/primitivo) sin evidencia previa de que LA PUERTA que abre existe, importa o lleva al objetivo. Ejemplo prototípico: horas crackeando/buscando la password de un usuario para entrar por un servicio... cuando no había evidencia de que el objetivo estuviera detrás de esa puerta.

## Principio central: PUERTAS ANTES QUE LLAVES

Clasifica cada puerta (objetivo intermedio real) antes de perseguir cualquier llave:

| Clase | Definición | Política |
|---|---|---|
| 🔴 **Puerta confirmada** | Evidencia directa de que existe Y da al objetivo (flag/root/etc.): p.ej. ya viste la flag tras esa auth, o el sistema declara el contenido ahí | Persigue sus llaves con toda la energía |
| 🟡 **Puerta probable** | Estructura típica/contexto sugiere fuertemente la puerta, pero sin verificación (p.ej. hipótesis razonable de ubicación de flag) | Primero VERIFICA barato (¿existe home? ¿permisos? ¿listener?) ANTES de invertir en llaves |
| 🟠 **Puerta especulativa** | Solo existe en tu cabeza como deseo ("seguro hay algo tras este login") | PROHIBIDO invertir más de ~15 min salvo que surja evidencia |

**Corolario: no construyas llaves para puertas sin confirmar.** Cada campaña grande de cracking/brute/bypass necesita primero responder: ¿QUÉ puerta abre, con qué EVIDENCIA existe esa puerta, y qué marca el fin si la abro?

## 2️⃣ Enumeración deubicación-de-flags PRIMERO (en labs)

En HTB/labs, tras el primer foothold haz SIEMPRE antes de cazar creds:
```
1. ¿Cuántos sistemas/topología total? (¿hay hosts internos no vistos?)
2. ¿Dónde ESTÁN los flags en esta topología? Genera TODAS las hipótesis con su evidencia:
   ls -la /home/*; homes existentes; ¿usuarios locales vs dominio?
   Windows remotos conocidos: Desktop\Administrator\Desktop\user.txt es ubicación clásica
3. Rankea por accesibilidad actual: ¿qué contexto YA tengo podría verlas?
4. La respuesta dicta QUÉ credencial vale la pena conseguir (al revés de lo intuitivo)
```
**Nunca asumas que el usuario dueño del foothold es quien guarda el flag ni que su password es necesaria**: en topologías multi-sistema el flag puede estar donde llegas con OTRA identidad completamente distinta.

## 3️⃣ Route backlog rankeado (la herramienta activa)

Mantén tabla viva visible en el runlog/board, re-ranking tras CADA hallazgo (generada desde SQLite con `python resources/scripts/route_rank.py --db engagement.db --eng <id> rank --format markdown`, ver `resources/recipes/KB-ROUTE-01.md` — cero cálculo manual):

```
| # | Ruta (desde posición X hasta objetivo vía puerta P) | Puerta | Evid ∈{0,1,3,5} | Impact ∈{0,3,4,5} | Conf ∈[0,1] | Coste ∈[0,5] (0=min · 3=horas · 5=días; MÁS ALTO = MÁS CARO, la fórmula divide) | Riesgo ∈[0,5] | BackwardBonus ≤0.30 | Score | Estado |
Score = ((Evid + Impact) * (0.5 + Conf/2) * (1 + BackwardBonus)) / (1 + Coste + 0.5*Riesgo)
// Fórmula v2 NORMALIZADA (PROMPT_MAESTRO v2 §SCORING): el coste DIVIDE, no multiplica.
// Cabecera corregida: Coste iba invertido (0=horas) frente a la fórmula que divide, y faltaban Conf, Riesgo y Bonus como columnas. Sin ellas la fila no se puede recalcular.
// Corrección del fallo #9: multiplicar por coste hacía que rutas CARAS desplazaran a rutas baratas igual de prometedoras (causa de días perdidos en RedEye).
// Escalas cerradas: Evid ∈ {0,1,3,5} · Impact ∈ {0,3,4,5} · Coste ∈ [0,5] · Riesgo ∈ [0,5] · BackwardBonus ≤ 0.30 solo rutas backward-conectadas (R28)
// Las llaves caras solo valen si la puerta tiene evidencia — y ahora además solo suben si son BARATAS o MUY probables.
Reglas:
- Solo se trabaja la #1 (o #2 si empata ≥90% y su coste fallido es trivial)
- Toda ruta nueva entra rankeada, nunca se persigue porque "esté caliente" emocionalmente
- Muerte de ruta: 2 intentos consecutivos SIN EVIDENCIA NUEVA → graveyard con causa (anti-rabbit-hole)
- **Anti-trampa VPS/SSH sin credenciales (R14+R20):** nunca busques contraseñas o claves SSH en el PC del operador. Si no se entregaron credenciales en FASE 0, el puerto SSH sin pista queda en `STANDBY` y el backlog prioriza la superficie remota expuesta (URL pública + puertos/servicios no-SSH).
- Descubrimiento de puertas nuevas POR enumeración siempre puntúa alto
```

**Cierre de ronda en un comando:** tras cada ronda (post `record-step` o superficie nueva descubierta), ejecuta `resources/scripts/patrol.py --db engagement.db --eng <id> [--obs "…"]*` — ingesta de señal (P1), rescore (P2), backlog (P3), estado vivo (P4: graveyard, puertas R16, locks, fase) e informe con la próxima acción concreta (P5) en un solo markdown (`resources/recipes/KB-PATROL-01.md`). La tabla de arriba es el grafo; patrol es el grafo CRUZADO CON EL ESTADO VIVO: lo que la tabla sola no te dice (puertas que esperan evidencia, ruta #1 ya leaseada, graveyard con cooldown vivo).

## 4️⃣ Anti-ceguera estructural: mírate a TI como destino

Error recurrente de todo pentester/modelo: trabajar solo "hacia dentro". En cada foothold pregúntate explícitamente:
- ¿Puedo montar servicios RECEPTORES que otras identidades/sistemas remedios usen involuntariamente hacia MÍ? (auth capturas, callbacks SSRF, webhooks pendientes, integraciones automáticas automáticas revisoras de contenido confían)
- Contexto enterprise moderno: **tokens de integraciones/bots con funciones automáticas suelen heredar confianza humana** — un token leakado vale más que mil hashes.
Estas rutas se puntúan igual en el backlog pero deben generarse deliberadamente o son invisibles.

## 5️⃣ Regla de oro de coste

Tiempo de máquina/tokens es dinero reputacional: cada hora en ruta A es una hora menos para B,C,D. Si tras una ronda completa (~20 min) una línea del backlog sigue al mismo nivel de evidencia INICIAL sin producir datos nuevos — la ruta tenía mala relación señal/esfuerzo desde el principio: anótalo en auditoría como detección-fallida (¡es tan valioso como un exploit!).

## 6️⃣ Armamento con puerta-test (extensión R16 validada en combate)

La regla puertas-antes-que-llaves aplica IGUAL a la infraestructura propia que piensas construir:
1. Antes de invertir en un receptor/parser/arsenal caro → mini-test-de-puerta: *"¿el visitante previsto hablará este protocolo en este contexto?"* Ejemplo real costoso: receptor 401-Negotiate construido y validado... para descubrir después que el fetcher-visitante nunca manda Authorization cross-origin sin allowlist. 30s de test-conocimiento-cliente habrían reordenado el backlog antes.
2. Las **reglas del cliente** dominan la arquitectura del receptor (browsers/harnesses tienen reglas estrictas: single-label vs FQDN, navegación top-level vs subrecursos, allowlists implícitas — ver módulo red-ops §receptor).
3. Un arma sin visitante-verificado es una fila del backlog más — puntúala igual que cualquier ruta especulativa 🟠 time-boxada.
