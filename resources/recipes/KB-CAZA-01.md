# KB-CAZA-01 — MODO CAZA: elegir target sin target previo
Estado: ✅ VERIFICADA | Origen: episodio lab-web-cf (el target target introducido manualmente por el operador) + patrón ya probado en el ecosistema (`/cve-hunt` cola TARGETS.md + criterios fase 0 + NONSTOP + notificación al cambiar de target; `hackerone/AGENTS.md` intel previa) | Última prueba: 2026-12-25

## ¿Cuándo? (señal-disparo exacta)
El prompt de engagement NO trae target: «lanza un pentest», «ataca algo», «modo caza», o un blanco vago sin dominio/host. Dispara en FASE 0 punto 1. NO dispara cuando el operador dio dominio explícito o el registro está vacío (entonces sí se pregunta).

## Precondiciones verificables
- `resources/targets/targets.md` existe con ≥1 fila `COLA`/`ACTIVO` — el registro ES el pool (R51: repo = memoria portable; la skill viaja sola y el target no conoce al operador).
- `resources/scripts/target_hunt.py` — stdlib pura, py_compile OK 25-dic-2026.
- Python 3.x en el operador.

## Ejecución exacta (argv tipado)
```bash
cd "<raíz de la skill>"   # canónica: ~/.config/opencode/skills/trazer
python -B resources/scripts/target_hunt.py --db "./pentest-example/engagement.db"   # ranking humano + señal de rotación
python -B resources/scripts/target_hunt.py --include-activo --json                              # machine-readable
python -B resources/scripts/target_hunt.py --log-db "<db>" --eng <engagement_id>                # + fila en decisions
```
Exit codes: **0** = #1 `VIVO` (arrancar) · **1** = pool vacío (preguntar/añadir fila) · **2** = hay candidatos pero ninguno VIVO (elegir condicional: confirmar superficie primero).

## Parser/salida esperada
Ranking `>> #N <target> <clase> <vivabilidad> última: <Xd|nunca>` + línea de rotación (clase/notas del último engagement leído de `--db`) + `ELEGIDO:` + siguiente paso exacto (`init_engagement.py init` → `engagement_runner.py … start --target`). Con `--log-db`: fila en `decisions` (`action=TARGET_HUNT`, `result` PASS si #1 VIVO, PARCIAL si condicional).

## Prueba positiva (oráculo R39) — 2026-12-25
Registro sembrado con 10 targets reales (lab-web-cf `ACTIVO` + 9 `COLA`: programas H1 authorized-lab-targets, WordPress core, Gutenberg, Omarchy, HTB Starting Point). Cuatro rutas ejecutadas:
- **T1** pool COLA por defecto → 9 candidatos `SIN_PROBAR` rankeados por frescura, ELEGIDO condicional, exit 2 ✓
- **T2** `--include-activo` → target.example.invalid sondeado EN VIVO (`target.example.invalid:443 abierto`) → #1 `VIVO`, exit 0 ✓
- **T3** `--log-db` sobre copia de `pentest-example/engagement.db` → fila `dec_c4e4d7a526` `TARGET_HUNT` / `target.example.invalid … (VIVO)` / `PASS` ✓
- **T4** registro inexistente → exit 1 ✓
- **Bug cazado en el camino** (la prueba pagó): `socket.getaddrinfo(host, None)` devuelve sockaddr con **puerto 0** → todos los `connect()` fallaban y todo salía `MUERTO_HOY`. Corregido con `getaddrinfo(host, p, proto=IPPROTO_TCP)` por puerto + normalización de placeholders (`—`/vacío → `SIN_PROBAR`, no `MUERTO_HOY`).

## Gotchas/confusiones
- **`SIN_PROBAR` ≠ `MUERTO_HOY`**: `—` en probe = superficie sin confirmar (puede vivir; hay que confirmarla antes de FASE 1). `MUERTO_HOY` = sondeado y caído HOY (DNS/TCP) — puede revivir mañana; no reescribir el registro por un día malo.
- **La caza NO reescribe el registro**: estados (COLA→ACTIVO→QUEMADO) y fechas de «última corrida» los mueve el operador al arrancar/cerrar el engagement, con motivo en Notas. `QUEMADO` solo vuelve con motivo nuevo documentado (GRAVEYARD-como-pista / «SIEMPRE HAY CAMINO»).
- **Rotación de clase = señal, no puntuación**: el script dice cuál fue la última clase corrida; la rota el operador (dos `web/PHP` seguidos cuando hay clase virgen = wasting rounds).
- **Fit objetivo = señal, no veredicto** (`--goal root|admin`): si el prompt trae condición de victoria, el ranking pesa el fit objetivo-clase (máquina/sistema → root; código-propio/plugin → admin; SaaS-bounty → admin sin confirmar) ANTES que la frescura. **Lección run 28 (saas-target-example):** sin `--goal` el desempate es ALFABÉTICO y un SaaS gigante (saas-target-example) ganó a una máquina donde root es literal (HTB) → 2 h para confirmar que estaba cerrada (veredicto ADMIN NO, open redirect Low). Con `--goal root` el cazador elige HTB Starting Point #1. El operador puede sobreescribir el fit.
- **Target fuera del registro → no existe** (R51): añadir fila con su autorización en Notas ANTES de atacar.
- **No sustituye al ROE**: FASE 0 sigue exigiendo alcance/ROE del elegido; lo que cambia es que no se pregunta «¿qué ataco?» sino que se propone, se registra y se notifica — el operador puede vetar desde el móvil sin frenar el run.
- Sondeo = TCP connect pelado: tras CDN/WAF estricto un `MUERTO_HOY` puede ser throttle, no muerte — confirmar con otra fuente (intel-web R37) antes de descartar.

## Historial versión
v1 (2026-12-25): creada extrayendo el patrón de caza ya probado del ecosistema (`/cve-hunt`: cola + criterios fase 0 + NONSTOP + notificación al cambiar de target; `hackerone/AGENTS.md`: intel previa antes de elegir). Registro sembrado con 10 targets reales. 4 pruebas (T1-T4) + fix del bug del puerto 0. Gancho en SKILL.md FASE 0 punto 1 (MODO CAZA, transversal sin número-R).
v2 (2026-12-25): `--goal root|admin` tras el run 28 (saas-target-example) — el desempate alfabético del ranking mandó a un SaaS gigante (saas-target-example, admin sin superficie) cuando el objetivo era root/admin; con `--goal` el fit objetivo-clase pesa antes que la frescura y HTB Starting Point (root literal) sale #1. saas-target-example → QUEMADO (veredicto ADMIN NO en Notas). Prueba: baseline saas-target-example #1 vs `--goal root` → HTB #1, Omarchy #2, bounty al fondo.
