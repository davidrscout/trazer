# KB-GQL-01 — Extractor GraphQL / Relay `doc_id` y Oráculo Diferencial HTTP-200 Multi-Rol
Estado: ✅ VERIFICADA | Origen: Auditoría GraphQL / Relay multi-tenant en Trazer v2.x | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Ante aplicaciones SaaS/móviles que usan GraphQL o queries persistidas de Relay (`doc_id` en bundles JS) para extraer mutaciones con IDs secundarios sensibles y evaluar respuestas `200 OK` entre cuentas de prueba propias sin falsos positivos.

## Precondiciones verificables
- Bundles JS/TS descargados localmente o esquemas `.graphql`/`.gql` en disco (`resources/scripts/graphql_authz_matrix.py`).
- Para `eval-diff`: respuestas JSON capturadas exclusivamente entre **cuentas de prueba propias** (p. ej. `Test Account A` propietaria y `Test Account B` sin permisos).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py graphql extract <ruta_bundles_o_repo>
python -B trazer.py graphql eval-diff --owner owner_resp.json --challenger challenger_resp.json --kind query
python -B trazer.py graphql self-test
```

## Parser/salida esperada
- `extract`: mutaciones y queries rankeadas por riesgo de autorización (`business_id`, `ad_account_id`, `page_id`, `pixel_id`, `org_id`, `workspace_id`), con `doc_id` de Relay y plan de matriz en 4 casos (`TC1`..`TC4`).
- `eval-diff`: veredicto JSON determinista (`ENFORCED_DENIAL`, `CROSS_ACCOUNT_DATA_LEAK`, `UNAUTHORIZED_MUTATION_SUCCESS`, `PARTIAL_MUTATION_OR_DATA_LEAK_DESPITE_ERROR`) más bandera `private_id_existence_oracle`.

## Prueba positiva (oráculo R39) — 2026-12-26
`[PASS] graphql_authz_matrix self-test: doc_id=8819203948571625, oracles=(ENFORCED_DENIAL, CROSS_ACCOUNT_DATA_LEAK)`:
- Extrae `BizPixelTransferMutation` (`doc_id=8819203948571625`) pese a objetos anidados `metadata: {}`.
- Control negativo: respuesta HTTP 200 con `data: {businessNode: null}` y `Permissions error` -> `ENFORCED_DENIAL` (cero falsos positivos por código 200).
- Caso positivo: respuesta parcial con `billingSecret` presente junto a un error en otro subcampo -> `CROSS_ACCOUNT_DATA_LEAK`.

## Gotchas/confusiones
- **Jamás usar IDs de usuarios reales de terceros:** en cualquier entorno compartido o programa externo toda prueba `TC2`/`TC3`/`TC4` usa exclusivamente identificadores creados dentro de cuentas de test propias.

## Historial versión
v1 (2026-12-26): lanzamiento en Trazer v2.1 con soporte de artefactos Relay `__d(...)` y comparador AST de hojas JSON no nulas.
