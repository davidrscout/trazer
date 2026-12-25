# KB-VECT-01 — Matriz de vectores de entrada: del fingerprint al catálogo COMPLETO por servicio, con estado de grafo por vector

Estado: ✅ verificada con `vector_matrix.py --self-test` (18 aserciones) + renders reales (modo humano, modo grafo, JSON, fail-closed) | Origen: petición «llevar al límite del hacking — entrar en cualquier lado» | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
1. **Tras FASE 1, con el fingerprint en mano**: cualquier servicio detectado (puerto/banner/servicio) dispara la enumeración de TODOS sus vectores Known, no solo los que tienen señal confirmada. La señal abre la puerta; el catálogo garantiza que nada dentro de la puerta se explore a ciegas.
2. **Cierre de ronda con `patrol.py`**: con `--db --eng`, la matriz marca cada vector VERIFIED/GRAVEYARD/…/LIBRE. Los LIBRE del servicio activo son la cola de trabajo siguiente — «entrar en cualquier lado» se vuelve mecánico: o el vector está en el grafo, o queda LIBRE explícito.
3. **Antes de dar un servicio por agotado**: si un servicio tiene LIBREs sin justificar, no está agotado — se vuelven a rankear por prior y se atacan o se registran como descartados (negative_findings vía `route_rank.py`).
4. **Superficies sin puerto** (APK, firmware, LLM, GUI): la sección MÓVIL/FIRMWARE/LLM/GUI las cubre por palabra clave (`apk`, `firmware`, `llm`, `gui`, …) — el catálogo no depende de nmap.

## Precondiciones verificables
1. Python 3.10+, solo stdlib (sqlite3 opcional para el modo grafo). Cero red.
2. `resources/patterns-library/vectors.md` parseable (20 secciones, 109 vectores). Si falta o no tiene tablas: fail-closed rc=2 — la matriz NUNCA improvisa vectores.
3. Modo grafo: `--db` y `--eng` juntos (o ninguno); el engagement debe existir (`engagement_runner.py start`). DB o engagement ausentes → rc=2.
4. Códigos de salida: 0 = ok (con o sin cobertura en grafo) · 1 = el fingerprint no casa con ninguna sección (válido: obs sin servicios conocidos) · 2 = fail-closed (vectors.md ilegible, `--db` sin `--eng` o al revés, DB/engagement inexistentes, sin `--obs`). El 2 de argparse se remapea a 2 ya.

## Ejecución exacta
```bash
# Modo humano: fingerprint → servicios + vectores completos (prior desc)
python -B resources/scripts/vector_matrix.py --obs "22/tcp open ssh; 445 microsoft-ds; 80 443 http"

# Modo grafo: + estado por vector (LIBRE si no hay arista) y cobertura
python -B resources/scripts/vector_matrix.py --obs "22/tcp open ssh" --db engagement.db --eng t1

# Máquina: mismo dato en JSON (total en_grafo/libre incluido)
python -B resources/scripts/vector_matrix.py --obs "80 http" --json

# Batería determinista
python -B resources/scripts/vector_matrix.py --self-test
```

## Parser/salida esperada
Renders REALES del script. Modo grafo (DB temporal con `ssh-key` VERIFIED y `ssh-password-spray` GRAVEYARD):
```text
VECTOR MATRIX — fingerprint: «22/tcp open ssh»
Servicios detectados (1): SSH (22)

## SSH (22) — 6 vectores · COBERTURA 2/6 (4 LIBRE)
  0.85 [campo] ssh-key                  Clave privada reutilizada / authorized_keys débil → VERIFIED
  0.70 [corpus 794] ssh-password-spray       Spray de contraseña con usuarios enumerados → GRAVEYARD
  0.60 [clásico] ssh-banner               Banner/versioned → fingerprint fino → LIBRE
  0.50 [clásico] ssh-cve                  Bypass de auth por versión CVE → LIBRE
  0.30 [clásico] ssh-agent                Agent forwarding / keys del propio host → LIBRE
  0.25 [backlog] ssh-knock                Port knocking / servicios tras knock → LIBRE

TOTAL: 6 vectores · 2 en grafo · 4 LIBRE (sin explotar o sin registrar)
```
Modo humano multi-servicio (extracto REAL; 5 servicios detectados, 51 líneas):
```text
VECTOR MATRIX — fingerprint: «22/tcp open ssh; 445 microsoft-ds; 80 443 http»
Servicios detectados (5): SSH (22), SMB (445/139), WEB — auth y acceso (80/443/8080/…), WEB — inyección y ejecución, WEB — lógica, estado y superficie

## SSH (22) — 6 vectores
  0.85 [campo] ssh-key                  Clave privada reutilizada / authorized_keys débil
  0.70 [corpus 794] ssh-password-spray       Spray de contraseña con usuarios enumerados
  ...
## WEB — inyección y ejecución — 8 vectores
  0.65 [corpus 234] web-cmd-injection        Command injection en params/features
  ...
```
Fail-closed y vacío (rc en stderr/stdout reales):
```text
$ vector_matrix.py --obs "hola"
SIN SERVICIOS: el fingerprint no casa con ninguna sección de vectors.md   → rc=1
$ vector_matrix.py --obs "ssh" --db /no.db --eng t1
vector_matrix: DB o engagement inexistente: /no.db / t1                    → rc=2
```
El modo JSON devuelve `{fingerprint, con_grafo, servicios:[{seccion, puertos, vectores:[{vector, tecnica, prior, origen, estado}]}], total:{vectores, en_grafo, libre}}`.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
`vector_matrix.py --self-test` monta un fixture real (tempdir + `init_engagement.init_db` + aristas insertadas) y verifica 18 aserciones:
- A01–A03: parseo de `vectors.md` (≥20 secciones, 29 tokens canónicos presentes).
- A03b: **recuento exacto por sección (109 vectores)** — una fila corrompida en el catálogo (pipe sin escapar, columna perdida) se descubre aquí, no en campo. Ya mordió una vez: `web-cmd-injection` tenía una pipe dentro de la celda y el parser la comía; el recuento exacto la delató.
- A04–A09: match por puerto (`22`→SSH), palabra clave (`http`→las 3 secciones WEB), multi-sección (`8080`→WEB+JENKINS a la vez) y obs sin servicio (0 secciones).
- A10–A14: modo grafo — arista VERIFIED→VERIFIED, GRAVEYARD→GRAVEYARD, sin arista→**LIBRE explícito**, cobertura exacta 2/6.
- A15: fail-closed — DB inexistente, `--db` sin engagement y sin `--obs` → rc=2.
Oráculo R39: el self-test falla si el catálogo o el matcher cambian de forma no declarada.

## Gotchas/confusiones (CONFUSIONES minadas)
1. **`prior` es gate/corroboración, no término del score v2** — misma regla que `signals.md` (README de patterns-library): ordena la cola de ataque, no sustituye a `route_rank.py`.
2. **El token `Técnica` es CLAVE, no etiqueta**: casa con `edges.technique` en la DB. Renombrar `ssh-key` rompe el match con las aristas existentes — renombrar es migración, no cosmética.
3. **8080 abre WEB y JENKINS a la vez**: un puerto puede disparar varias secciones (más vectores a la vista). La matriz no filtra en silencio; elige el operador con `route-planner`.
4. **LIBRE ≠ «explorado y descartado»**: significa «sin arista en el grafo». Un vector probado y muerto debe registrarse (`route_rank.py attempt` → GRAVEYARD/FAILED) o la matriz lo seguirá mostrando como pendiente.
5. **Números de versión en el obs son ruido inofensivo**: «OpenSSH 8.2p2» suelta los números 8 y 2, que no casan con ningún puerto del mapa. Los puertos falsos solo importan si coinciden con un puerto real del mapa (162, 749, 5986…).
6. **El catálogo se edita en `vectors.md`, no en el script**: añadir un vector = una fila en el `.md` (Vector/Técnica/Núcleo/Respaldo/Prior/Origen). El parser es anclado a la derecha precisely para tolerar pipes dentro de celdas; A03b vigila el recuento.
7. **Origen del prior honesto**: `campo` = receta ✅ de este repo · `corpus N` = frecuencia en HexBrain (15316 reportes H1) · `clásico` = práctica estándar sin medición propia · `backlog` = candidato sin promover. No elevar un `clásico` a `campo` sin engagement real.

## Historial versión
- v1 2026-12-24: nace con `resources/patterns-library/vectors.md` (20 secciones / 109 vectores: SSH, Telnet, FTP, SMTP, SMB, NFS, SNMP, LDAP/Kerberos, ADCS, DNS/NTP, MSSQL, MySQL, PostgreSQL, Redis/Mongo, Oracle, RDP/WinRM/VNC, WEB×3, Docker/K8s/Cloud, Jenkins/Tomcat/Java, Móvil/Firmware/LLM/GUI) + `vector_matrix.py` (match puerto/palabra, estado de grafo por vector, JSON, fail-closed, self-test 18 aserciones). Motivo: cerrar el eje «entrar en cualquier lado» — ningún servicio se explora solo con los vectores que tienen señal; todos los suyos se enumeran y su estado queda verificable.
