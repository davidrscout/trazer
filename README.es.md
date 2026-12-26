<div align="center">

<img src="assets/banner.jpg" alt="Trazer — Red Hunter · Motor de Seguridad Ofensiva Basado en Evidencia" width="100%" />

# Trazer

### Red Hunter · Motor de Seguridad Ofensiva Basado en Evidencia · Runtime Auditable para Agentes

**Motor portable de seguridad ofensiva gobernado por doctrina para agentes de IA** (`SKILL.md` + más de 15.450 líneas de Python 3 basado en biblioteca estándar + ledger SQLite WAL de 31 tablas). Diseñado para convertir agentes LLM en operadores disciplinados, *fail-closed* y auditables para **engagements autorizados**.

<br>

[English](README.md) · **Español**

</div>

---

> ## 🚨 Aviso legal y de uso autorizado — Lee esto primero
>
> **Trazer se publica exclusivamente para pruebas de seguridad autorizadas, investigación defensiva, programas de Bug Bounty dentro de alcance explícito, CTFs y laboratorios aislados.**
>
> - **Autorización escrita previa obligatoria:** nunca ejecutes escaneos, sondas ni explotación contra sistemas de los que no seas propietario o para los que no tengas permiso escrito y Reglas de Engagement (ROE).
> - **El acceso no autorizado es delito** (Código Penal español Art. 197 bis / 264, CFAA, Convenio de Budapest y normativa local aplicable).
> - **Sin garantía ni responsabilidad:** el repositorio se entrega *"TAL CUAL"* (*AS IS*). Los autores y titulares de derechos no asumen ninguna responsabilidad por mal uso, daños o consecuencias legales. Consulta [**LEGAL.md**](LEGAL.md) y [**LICENSE**](LICENSE).

---

## Qué incluye Trazer

- **Doctrina operativa completa ([`SKILL.md`](SKILL.md)) + Kernel ligero para subagentes ([`SKILL-LITE.md`](SKILL-LITE.md)):** flujo maestro de Fase 0 a Reporte, aislamiento estricto **Host ≠ Target (R14/R20)**, prohibición de fuerza bruta especulativa (**R15**), *puertas antes que llaves* (**R16/R17**), Modo Investigación (**R18**), oráculos triples con control negativo (**R39**) e identidad aleatoria por engagement (**R51**).
- **14 módulos de dominio ([`modules/`](modules/)):** incluye el playbook universal **Source-First & Lógica de Aplicación v2.3** ([`modules/bug-bounty-source.md`](modules/bug-bounty-source.md), adaptable automáticamente desde tu prompt inicial a proyectos propios, labs o alcances externos), Web/API, Bypass Matrix & HTTP Desync, LLM/AI Security, Active Directory, Cloud/Containers, Mobile/Hardware, Firmware/Binary, Privesc Linux/Windows, GUI Web Lane (Playwright MCP), Intel Web compartimentada, Entry Points, Red Ops Infra y Decision Tree.
- **9 doctrinas operativas ([`ops/`](ops/))** — incluyendo enjambre multi-agente universal [`ops/multi-agent-bounty.md`](ops/multi-agent-bounty.md) — y **39 recetas verificadas ([`resources/recipes/`](resources/recipes/))**.
- **35 motores Python + CLI unificado ([`trazer.py`](trazer.py)) + Comando universal `/trazer` para OpenCode + Servidor MCP nativo de 19 herramientas (`trazer.py mcp`):** arranque en 1 comando con 7 sensores (`audit quickstart`, perfiles `standard` por defecto para proyectos propios, `lab` y `restricted`), auditor de memoria/overflows/lifetimes C/C++/Rust/Go (`systems_invariant_auditor.py`), analizador estático AST/variantes + dedup GitHub `--online` (`source_auditor.py`), taint AST y dominadores de grafo de llamadas (`taint_tracer.py`), extractor GraphQL/Relay `doc_id` y oráculo HTTP-200 (`graphql_authz_matrix.py`), auditor móvil/WebView/JSI/`postMessage` (`client_surface_auditor.py`), escáner de regresiones en `git diff` + scaffolder R39 (`diff_analyzer.py`), refutación adversarial SQLite (`bounty_pipeline.py`), memoria de arquetipos (`pattern_memory.py`) y suite causal de **19 guardianes + 9 mutaciones** (`regression_harness.py`).

## Instalación rápida

```bash
# macOS / Linux
git clone https://github.com/davidrscout/trazer.git
cd trazer && sh install.sh
```

```powershell
# Windows (PowerShell)
git clone https://github.com/davidrscout/trazer.git
cd trazer
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

## Verificación local (100% offline)

```bash
python -B trazer.py lint
python -B trazer.py test
python -B trazer.py vectors --obs "nginx 1.24"
```

## Licencia y Copyright

Copyright © 2026 **Trazer (`davidrscout`)**. Publicado bajo [**Licencia MIT**](LICENSE). Consulta [**LEGAL.md**](LEGAL.md) y [**SECURITY.md**](SECURITY.md).
