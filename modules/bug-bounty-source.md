# BUG BOUNTY & SOURCE-FIRST — Auditoría de Alta Señal (VRP / OSS / Aplicaciones)

> **Cuándo cargar:** programas oficiales de Bug Bounty / VRP dentro de alcance explícito, o auditorías de código fuente open-source y aplicaciones complejas. En este modo **NO se ejecuta reconocimiento de red agresivo** (`nmap --min-rate`, escaneos masivos ni fuzzing sin límite): el objetivo es encontrar **violaciones reales de fronteras de confianza** con cero ruido y cero falsos positivos.

---

## 1. Principios operativos del modo Bug Bounty

1. **Alcance y cuentas propias:** verifica siempre `SECURITY.md` y la política del programa (assets *in-scope*, cabeceras de investigador, límites de tasa y exclusiones). Toda prueba en aplicaciones web/API se realiza exclusivamente con **cuentas de prueba propias** (p. ej. cuentas de test oficiales del programa), nunca sobre datos ni cuentas de terceros.
2. **Estándar «100 % o no se reporta»:** ningún hallazgo sale sin causa raíz exacta (`archivo:línea` o flujo reproducible), control negativo (R39) e impacto demostrable sobre una frontera de confianza real. Sin impacto claro = `Informative` y pérdida de reputación.
3. **Anti-duplicados doble (al inicio y el día del envío):** antes de invertir horas —y de nuevo justo antes de reportar— revisa advisories publicados (GHSA/CVE), issues cerrados, PRs recientes de seguridad, changelogs y *hacktivity* pública del programa.
4. **Cero reportes teóricos sin verificar:** toda hipótesis generada con asistencia de IA debe contrastarse línea a línea contra el código fuente real o verificarse con una reproducción mínima y limpia en entorno autorizado.

---

## 2. Pipeline Source-First (6 fases para OSS, SDKs, protocolos y clientes)

Diseñado para proyectos con código fuente disponible (librerías, protocolos de consenso, parsers, clientes móviles/escritorio, servicios backend):

### Fase A — Inteligencia previa y Threat Model (solo lectura)
- Lee `SECURITY.md`, documentación de arquitectura y modelo de amenazas declarado por el equipo.
- Identifica **qué promesas de seguridad hace explícitamente el proyecto** (p. ej. *"un host comprometido no puede recuperar claves en texto plano"*, *"el validador garantiza seguridad de memoria en código seguro"*, *"un proponente bizantino siempre genera evidencia"*). Las vulnerabilidades de mayor impacto nacen de romper **una promesa explícita del propio diseño**.
- Revisa los últimos 30–50 commits y advisories previos para mapear dónde suele fallar el proyecto y qué ya está parcheado.

### Fase B — Mapa de superficies y fronteras de confianza
Construye un mapa conciso en formato `entrada no confiable → transformación/validación → sumidero crítico`, priorizando:
- **Parsers y decoders** (formatos binarios, compresión, deserialización, esquemas, URLs, JWT/ASN.1).
- **Límites de recursos y máquinas de estado** (asignaciones proporcionales a entrada externa, reinicios de estado, *caps* por ronda/petición).
- **Validadores y código `unsafe` / FFI / manejo de memoria** (invariantes que el validador asume pero el iterador o consumidor no revalida).
- **Control de acceso, criptografía y fronteras entre procesos** (enclaves, IPC, helpers con privilegios elevados, manejo de rutas/archivos).

### Fase C — Extracción de invariantes y Diff-Hunting
- **Búsqueda de rutas hermanas (*variant analysis*):** cuando un archivo aplica una comprobación de seguridad en 6 sitios (p. ej. `is_invalid_raw`, revocación de credenciales, validación de límites), comprueba **todos los sitios equivalentes** donde pudo omitirse.
- **Divergencia frente a especificación o implementación de referencia:** compara la validación de entrada del target contra la RFC, especificación del formato o librería de referencia (p. ej. qué rechaza la implementación de referencia que el target acepta silenciosamente).
- **Auditoría de commits recientes:** revisa features nuevas y parches de seguridad recientes (`git log --grep="fix\|security\|validate"`). Los fixes parciales suelen dejar rutas paralelas sin cubrir.

### Fase D — Verificación adversarial en 2 fases (eliminación de falsos positivos)
Antes de escribir código de reproducción, separa siempre dos roles (en turnos o subagentes independientes):
1. **Propuesta (Investigador):** presenta la hipótesis con traza completa (`entrada → paso 1 → paso N → sumidero`), precondiciones exactas y promesa de seguridad violada. Si falta un paso en la traza → se descarta.
2. **Refutación (Verificador adversarial):** intenta **tumbar** la hipótesis leyendo el código real aguas arriba y aguas abajo:
   - ¿Existe un middleware, validador o restricción de tipos que impida alcanzar ese estado?
   - ¿Requiere precondiciones fuera del *threat model* del proyecto?
   - ¿El efecto real coincide con la severidad reclamada o es solo un error benigno / *self-impact*?
   Solo las hipótesis que sobreviven a la refutación pasan a reproducción.

### Fase E — Auditoría de lógica de negocio y control de acceso (SaaS / API / GraphQL)
En aplicaciones endurecidas donde las vulnerabilidades triviales están cubiertas por frameworks y WAFs, el valor real está en la **lógica de dominio**:
- **Matriz de autorización multi-rol:** construye la matriz `(Rol / Tenant A, Rol menor, Usuario B externo) × (Recurso / Mutación / Endpoint)` usando exclusivamente cuentas de prueba propias y `http_workbench.py diff`.
- **Ciclo de vida y transiciones de estado:** permisos residuales tras revocar un rol o invitación, transferencias de propiedad, recursos compartidos entre workspaces/organizaciones y coherencia entre APIs (web REST vs. GraphQL vs. API móvil).
- **Integraciones y features recién lanzadas:** webhooks, importadores/exportadores, flujos OAuth/SSO entre productos y nuevas herramientas o asistentes de IA (`modules/llm-ai-security.md`).

### Fase F — Reproducción mínima local y reporte de alta señal
- **PoC mínimo y aislado:** añade un test unitario limpio al harness del propio proyecto (sin modificar el código bajo prueba) que incluya **dos casos lado a lado**:
  1. **Control sano (`control_*`):** entrada o flujo legítimo que demuestra el comportamiento esperado.
  2. **Caso vulnerable (`issue_*`):** misma estructura variando únicamente el campo/condición raíz, demostrando la violación de la invariante (R39).
- **Remediación mínima en el origen:** propone el cambio más pequeño y limpio en el último punto de decisión confiable, alineado con los patrones del propio repositorio.

---

## 3. Checklist final antes de enviar cualquier reporte

- [ ] Asset explícitamente **in-scope** en la versión o commit actual.
- [ ] Alineado con el *threat model* del proyecto (sin precondiciones irreales ni *self-impact*).
- [ ] Traza `archivo:línea` verificada en el código actual (o flujo HTTP completo con cuentas propias).
- [ ] Reproducción mínima ejecutable + **control negativo** (R39) + transcript limpio guardado.
- [ ] Revisión **anti-duplicados** hecha el mismo día (advisories, PRs, issues, changelog).
- [ ] Remediación concreta y mínima propuesta.
- [ ] Cero datos reales de terceros y cero secretos locales en evidencias o logs.
