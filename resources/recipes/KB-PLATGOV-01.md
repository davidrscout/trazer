# KB-PLATGOV-01 — Gobernanza de plataforma: RBAC de 7 roles, regla de dos (doble firmante) y ciclo de vida de laboratorio aislado

Estado: ✅ verificada con `platform_gov.py self-test` (53 aserciones) + uso real sobre la DB del engagement VPS (migración lazy, grant/check DENY-fail-closed, ciclo de lab completo con purga) | Origen: las 3 confesiones H del gap-analysis de ARTEX (RBAC multi-rol · doble aprobador · ciclo de vida de laboratorio) | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
1. **Antes de una acción A3/A4** (alto riesgo R42): `request-approval --action-class A3|A4` abre la aprobación y la **regla de dos** exige 2 firmantes DISTINTOS antes de ejecutar; el requester nunca firma su propia petición.
2. **Cuando la acción la ejecuta un actor que no sos vos** (traspaso, auditoría, multi-usuario, segundo agente): `grant-role` una vez por actor×ámbito y `check` antes de CADA operación — ALLOW/DENY mecánico, no intuición.
3. **Cuando una máquina necesita entorno aislado y desmontable** (instancia HTB, snapshot, re-ejecución limpia): `lab-start` → trabajar solo dentro de su root → `lab-evidence --sha256` → `lab-teardown [--purge]`. Fuera del plano PLANNED→RUNNING→EVIDENCING→TEARDOWN→TERMINATED, todo es fail-closed.
4. **DB antigua de 28 tablas**: no hay que migrar nada a mano — cualquier comando `platform_gov` sobre una DB vieja recrea las 3 tablas W4 con `IF NOT EXISTS` (migración lazy, filas previas intactas).

## Precondiciones verificables
1. Python 3.10+, solo stdlib (`sqlite3`). Cero red, cero dependencias.
2. Esquema con W4 (31 tablas vía `init_engagement.sql`) O DB antigua: la migración lazy de `connect()` aplica el DDL W4 al abrir. Ambas rutas cubiertas por el self-test.
3. La rejilla de permisos replica `server/rbac.go` de ARTEX: `viewer`/`auditor`=read · `operator`=+operate · `security_operator`=+security_write · `security_admin`=+security_approve · `approver`=read+approve · `admin`=todo. Mínimo privilegio por construcción.
4. Ámbito: un rol por actor×ámbito (índice único sobre `actor_roles(actor, COALESCE(engagement_id,''))`); el rol de engagement GANA sobre el global.
5. Códigos de salida: 0 = ok/ALLOW · 1 = observación válida (DENY por permiso faltante) · 2 = fail-closed (rol/acción/lab desconocidos, transición ilegal, sobre-firma, decisión ya tomada).

## Ejecución exacta
```bash
# RBAC: otorgar y comprobar
python -B resources/scripts/platform_gov.py --db engagement.db grant-role --actor ana --role operator
python -B resources/scripts/platform_gov.py --db engagement.db check --actor ana --action operate        # ALLOW rc=0
python -B resources/scripts/platform_gov.py --db engagement.db check --actor ana --action approve        # DENY rc=1

# Ámbito por engagement (gana sobre el global)
python -B resources/scripts/platform_gov.py --db engagement.db grant-role --actor ana --role viewer --engagement t1
python -B resources/scripts/platform_gov.py --db engagement.db check --actor ana --action operate --engagement t1   # DENY rc=1

# Regla de dos (A3/A4) — 2 firmantes distintos, requester fuera
python -B resources/scripts/platform_gov.py --db engagement.db request-approval --action-class A3 --requester operator_a
python -B resources/scripts/platform_gov.py --db engagement.db sign --approval appr_xxx --signer ana     # 1/2 PENDING
python -B resources/scripts/platform_gov.py --db engagement.db sign --approval appr_xxx --signer luis    # 2/2 APPROVED

# Ciclo de vida de laboratorio aislado
python -B resources/scripts/platform_gov.py --db engagement.db lab-start --machine htb-01
python -B resources/scripts/platform_gov.py --db engagement.db lab-evidence --lab lab_htb-01 --sha256 "sha256:..."
python -B resources/scripts/platform_gov.py --db engagement.db lab-teardown --lab lab_htb-01 --purge
python -B resources/scripts/platform_gov.py --db engagement.db lab-status --lab lab_htb-01

# Batería determinista
python -B resources/scripts/platform_gov.py self-test
```

## Parser/salida esperada
Cada comando emite UNA línea JSON (maquinaria-friendly) y codifica el veredicto en el rc:
- `check` → `{actor, role, scope, action, verdict: ALLOW|DENY, reason?}`. DENY trae `permisos-del-rol` (la rejilla completa del rol) para que el operador sepa qué rol cerraría la puerta.
- `request-approval` → `{approval_id, action_class, requester, firmantes-requeridos: 1|2, status: PENDING}`.
- `sign` → `{approval_id, signer, seq, firmantes: "n/m", status, approver?}`; al completarse, `approver` = firmantes en orden de firma (`ana,luis`).
- `lab-*` → `{lab_id, state, transicion: "DE→A", root_dir?, evidencias?, root_purgado?}`; transición ilegal → `{error: "transición ilegal X→Y", legales: [...]}` con rc=2.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
`platform_gov.py self-test` monta fixture real (tempdir + `init_engagement.init_db`) y verifica **53 aserciones** en 4 bloques:
- RBAC: rejilla completa de los 7 roles (quién puede read/operate/write/approve/admin), actor sin rol = rc 2, acción desconocida = rc 2, idempotencia (`ya-existencia`), reemplazo de rol, ámbito por engagement ganando al global.
- Regla de dos: A3 exige 2 firmantes; requester auto-firma = rc 2; firmante duplicado = rc 2; 1/2 sigue PENDING; 2/2 → APPROVED con `approver=ana,luis`; sobre-firma tras APPROVED = rc 2; A1 con 1 firma basta.
- Laboratorio: arranca en RUNNING con root creada en disco; evidencia → EVIDENCING (sha acumulado); segunda evidencia permitida; lab_id duplicado se auto-sufija; teardown → TERMINATED; sobre-TERMINATED = rc 2; `--purge` borra el root, sin él se conserva; lab desconocido = rc 2.
- Migración lazy: DB sin las 3 tablas W4 → `connect()` las recrea y grant/check funcionan sobre ella.
Uso real además del self-test: DB del engagement VPS (`pentest-vps-176-65-149-83/engagement.db`, 28 tablas) migrada lazy con `grant-role`+`check`+ciclo de lab completo. En el harness, `G9_SQLITE_31_CONTRACT` verifica las 3 tablas, la regla de dos (A3 con 2 firmantes → APPROVED) y el plano de lab (RUNNING→TERMINATED rechazado + CHECK de estado fuera del plano).

## Gotchas/confusiones (CONFUSIONES minadas)
1. **DENY (rc=1) ≠ fail-closed (rc=2)**: un DENY por permiso es una observación VÁLIDA (el rol existe y manda); rc=2 es «no sé quién sos / qué pedís» (sin rol, acción o lab desconocidos, transición ilegal). Automatizar sin distinguirlos convierte cada mínimo privilegio en error.
2. **El requester NO firma su propia petición**, aunque tenga rol `approver` — la regla de dos mide firmantes DISTINTOS del solicitante.
3. **Sobre-firma tras APPROVED = rc 2**, no «firma extra ignorada»: las firmas son append-only pero la decisión es estable; reabrir es otro `request-approval`.
4. **El CHECK del DDL valida el estado, no la transición**: `labs.state` acepta cualquier miembro del plano, pero `LAB_FLOW` (en `platform_gov.py`) decide qué transiciones son legales. G9 prueba las dos capas; el runner nunca salta el plano.
5. **`--purge` borra el root en disco; sin él TERMINATED conserva el directorio** — la evidencia sobrevive al lab. Purjar es decisión de higiene, no del ciclo.
6. **Reemplazo de rol es UPDATE, no acumulación**: un actor×ámbito tiene UN rol (índice único). «Sumar roles» no existe; el privilegio se acumula por rejilla (`admin` ⊃ `security_admin` ⊃ …), no por grant repetido.
7. **La migración lazy nunca toca filas previas**: `IF NOT EXISTS` + índice único sobre expresión; las 21 tablas canónicas y las 7 de extensiones anteriores quedan byte-intactas (mismo contrato add-only que W2B/W3).

## Historial versión
- v1 2026-12-24: nace con la extensión W4 (`actor_roles` + `approval_signatures` + `labs`, 28→31 tablas add-only) y `platform_gov.py` (RBAC de 7 roles replicando `server/rbac.go` de ARTEX con ámbito global/engagement, regla de dos para A3/A4 con firmantes append-only, runner de laboratorio con plano fail-closed y purga opcional, migración lazy). Motivo: cerrar las 3 confesiones H del gap-analysis de ARTEX — «RBAC multi-rol: missing», «doble aprobador: sin», «ciclo de vida de laboratorio aislado: sin tabla lab ni runner» — con mecanismo verificable, no con promesa.