# KB-CLIENT-01 — Auditoría Estática de Clientes Móviles, WebViews, JSI y Puentes `postMessage`
Estado: ✅ VERIFICADA | Origen: Superficie Android/iOS/React-Native/OAuth en Trazer v2.1 | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Al auditar repositorios o SDKs móviles/clientes desempacados (`AndroidManifest.xml`, `Info.plist`, Kotlin/Java, Swift/ObjC, React Native/JSI o receptores OAuth/`postMessage` en TypeScript/JS).

## Precondiciones verificables
- Código o manifiestos extraídos localmente en disco (`resources/scripts/client_surface_auditor.py`, stdlib pura con guardia anti-DOCTYPE/XXE).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py client-audit scan <ruta_repo_cliente>
python -B trazer.py client-audit self-test
```

## Parser/salida esperada
Inventario de deep-links (`scheme://host/path`) y hallazgos priorizados por severidad: `ANDROID_EXPORTED_PROVIDER`, `ANDROID_CUSTOM_DEEPLINK_SCHEME`, `ANDROID_APPLINK_WITHOUT_AUTOVERIFY`, `IOS_CUSTOM_URL_SCHEME`, `WEBVIEW_JS_NATIVE_BRIDGE`, `WEBVIEW_INTENT_URL_SINK`, `REACT_NATIVE_JSI_BRIDGE_METHOD`, `POSTMESSAGE_BYPASSABLE_ORIGIN_CHECK`.

## Prueba positiva (oráculo R39) — 2026-12-26
`[PASS] client_surface_auditor self-test: findings=5, deeplinks=1`:
- Detecta `ContentProvider` exportado con `grantUriPermissions="true"`, deep-link `metaapp://webview` llegando a `webView.loadUrl(intent.dataString)` con `addJavascriptInterface`, y validación de origen evadible `event.origin.endsWith('.example.com')` (vulnerable a `attackerexample.com` o subdominios no confiables según expresión).

## Gotchas/confusiones
- Un componente `exported="true"` o un `@ReactMethod` es una **puerta de entrada**, no un bug por sí solo: hay que trazar qué datos del `Intent` o mensaje llegan a lectura de archivos, robo de tokens OAuth o ejecución JS en dominios autenticados.

## Historial versión
v1 (2026-12-26): lanzamiento en Trazer v2.1 con parser XML blindado contra entidades DTD, soporte `plistlib` y detector de puentes WebView/JSI/`postMessage`.
