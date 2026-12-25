# BUG BOUNTY & SOURCE-FIRST — Auditoría de Alto Señal (VRP / OSS / SaaS)

> **Cuándo cargar:** programas de Bug Bounty (Meta, Google VRP, HackerOne, Bugcrowd) o auditorías de código fuente open-source / CVE hunting. En este modo **NO se ejecuta FASE 1 de red (`nmap --min-rate`, `nuclei` masivo)**.

## 1. Reglas de oro del modo Bug Bounty

1. **Cero escaneo agresivo en producción:** respeta estrictamente los rate limits del programa, cabeceras de investigador requeridas y cuentas de prueba oficiales (ej. *Whitehat Test Accounts*). Nunca toques cuentas ni datos de terceros.
2. **100% o no se reporta:** ningún hallazgo sale sin PoC reproducible, control negativo (R39) e impacto de seguridad real (frontera de confianza violada). Sin impacto demostrable = `Informative` / daño de reputación.
3. **Anti-duplicados obligatorio ANTES de invertir horas y el mismo día del envío:**
   - Revisar `SECURITY.md`, GitHub Security Advisories, issues cerrados, PRs recientes (`fix`, `security`, `CVE`), changelog y hacktivity pública del programa.
4. **Cero "AI slop":** toda traza generada con asistencia de IA se valida ejecutando código real o reproduciendo la petición HTTP exacta con dos sesiones de prueba distintas.

## 2. Carril A — Auditoría Source-First (OSS / SDKs / Protocolos / Clientes)

Ideal para programas con repositorios en scope (Meta OSS, Google OSS VRP, Crypto/Consensus, librerías C/C++/Rust/Go/TS):

1. **Mapa de superficie de entrada (solo lectura):**
   - Parsers de formatos binarios/texto, deserializadores, validadores de esquemas, decoders, crypto custom, FFI/`unsafe`, manejo de paths/archivos y límites de recursos.
2. **Diff-hunting (donde viven los 0-days reales):**
   - Revisar commits recientes de features nuevas o refactors de seguridad (`git log -n 50 --stat`, PRs de validación). Los fixes parciales suelen dejar hermanos vulnerables en el mismo fichero o en otra ruta de entrada.
3. **Divergencia frente a especificación / implementación de referencia:**
   - Comparar el parser o máquina de estados del target contra la spec oficial o la implementación de referencia (ej. `liblzma`, RFCs, validadores hermanos).
4. **PoC mínimo en local (sin red):**
   - Escribir un test unitario aislado dentro del harness del proyecto (o fuzzer acotado) que demuestre el fallo con test de control sano al lado (`control_passes` vs `exploit_triggers`).

## 3. Carril B — SaaS Endurecido & Lógica de Negocio (Web / GraphQL / Mobile API)

En targets endurecidos (Meta, Google, grandes SaaS), los bugs clásicos son raros; el ROI real está en:

1. **Matriz de permisos multi-rol (IDOR / BOLA / BFLA):**
   - Probar con **2+ cuentas de prueba propias** (Admin, Editor, Viewer, Usuario B externo) usando `http_workbench.py diff`.
   - Foco en **roles compuestos**, invitaciones revocadas, transferencias de propiedad, recursos compartidos entre workspaces/páginas y mutaciones GraphQL.
2. **Features recién lanzadas e integraciones:**
   - Nuevos endpoints de IA/agentes (`modules/llm-ai-security.md`), exportadores, webhooks, OAuth/SSO cross-product y previews de enlaces (SSRF).
3. **Condiciones de carrera y máquinas de estado:**
   - Cupones, límites de cuota, verificación en dos pasos, cambios de email/rol simultáneos (reproducir ×2 con trazas frescas, R39).

## 4. Checklist de cierre antes de enviar reporte

- [ ] Asset explícitamente **in-scope** en la versión/commit actual.
- [ ] Precondiciones realistas y alineadas con el *threat model* declarado por el vendor.
- [ ] PoC mínimo ejecutable + **control negativo** (R39) + transcript limpio.
- [ ] Comprobación anti-duplicados ejecutada el mismo día.
- [ ] Cero datos reales de terceros y cero secretos locales en capturas o logs.
