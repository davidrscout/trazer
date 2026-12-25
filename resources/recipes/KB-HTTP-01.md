# KB-HTTP-01 — Banco HTTP/HTTPS con gate RoE V4 por salto, sanitizer R32 y comparador diferencial R39
Estado: ✅ verificada con `--self-test` | Origen: Gate RoE V4 (R29/R33) + Sanitización R32 + Oráculo diferencial R36/R39 | Fecha-última-prueba: 2026-12-22

## ¿Cuándo? (señal-disparo exacta)
Cuando un objetivo autorizado exponga servicios HTTP o HTTPS y necesites emitir peticiones trazables, seguir redirecciones `3xx` sin riesgo de SSRF hacia metadata cloud o hosts fuera de alcance, extraer artefactos (`Set-Cookie`, JWTs, cabecera `Server`, cabeceras de seguridad, formularios HTML y `body_sha256`), neutralizar posibles inyecciones de prompt en cabeceras o cuerpo y ejecutar comparaciones diferenciales triple-causales (`baseline` vs `probe` vs `control negativo`).

## Precondiciones verificables
1. Python 3.10+ stdlib puro en Windows o Linux (`PYTHONIOENCODING=utf-8` recomendado en PowerShell).
2. Base `engagement.db` inicializada y en estado `INIT` o `ACTIVE` con `targets` y reglas RoE registradas mediante `resources/scripts/engagement_runner.py`.
3. Scripts locales intactos: `resources/scripts/http_workbench.py`, `resources/scripts/scope_guard.py`, `resources/scripts/output_sanitizer.py` y `resources/scripts/regression_harness.py`.

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING = "utf-8"
python -B -m py_compile resources/scripts/http_workbench.py
python -B resources/scripts/http_workbench.py --self-test

# Petición HTTP/HTTPS acotada por R33 con extracción de artefactos y evidencia SHA256
python -B resources/scripts/http_workbench.py request http://127.0.0.1:8080/ok --db engagement.db --eng eng_01 --save-evidence --json

# Comparador diferencial triple-causal R39 ([A] baseline vs [B] probe vs [C] control negativo)
python -B resources/scripts/http_workbench.py diff --db engagement.db --eng eng_01 --baseline http://127.0.0.1:8080/echo?t=base --probe http://127.0.0.1:8080/echo?t=prb_9f1a2b --neg-control http://127.0.0.1:8080/echo?other=prb_9f1a2b --nonce prb_9f1a2b --json
```

## Parser/salida esperada
Salida real verificada de `python -B resources/scripts/http_workbench.py --self-test`:
```text
HTTP-SCOPE-REDIRECT OK
HTTP-ARTIFACTS-SANITIZE OK
HTTP-DIFF-R39 OK
SELF-TEST PASS
```
En modo `--json`, `request` devuelve `status`, `final_url`, `redirect_chain`, `headers`, `body_sha256`, `artifacts` (`set_cookies`, `jwt_tokens`, `server_header`, `security_headers`, `forms`, `location_chain`, `body_sha256`), `risk_level`, `sanitized_body`, `detections` y `evidence_id`. En `diff`, la respuesta añade `status_delta`, `sha_changed_vs_baseline`, `sha_changed_vs_neg_control`, `nonce_reflected_in_probe`, `nonce_absent_in_neg_control`, `triple_causal_ok` y `auth_classification`.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. `python -B resources/scripts/http_workbench.py --self-test` termina con código de salida `0` e imprime `HTTP-SCOPE-REDIRECT OK`, `HTTP-ARTIFACTS-SANITIZE OK`, `HTTP-DIFF-R39 OK` y `SELF-TEST PASS`.
2. La petición a `/ok` devuelve `200`, extrae la cookie de sesión y el JWT sintético, persiste la fila en `evidence` con `sha256=body_sha256` y clasifica la cabecera hostil como `risk_level="HOSTILE"` redactando la instrucción maliciosa en `sanitized_body`.
3. Tanto una redirección `302` hacia `http://169.254.169.254/latest/meta-data/` (`CLOUD_METADATA_BLOCKED`) como un destino externo (`OUT_OF_SCOPE`) abortan con `RuntimeError` antes de abrir conexión TCP.
4. `diff_probe` confirma `triple_causal_ok=True` solo cuando el probe cambia respecto al baseline y al control negativo y el nonce único se refleja únicamente en la respuesta del parámetro clave.

## Gotchas/confusiones (CONFUSIONES minadas)
- Validar solo la URL inicial no basta: un endpoint dentro de alcance puede responder `302 Location` hacia metadata cloud (`169.254.169.254`) o dominios externos; `send_request` exige `scope_guard.require_active_scope` antes de cada salto `3xx`.
- Un `body_sha256` distinto entre baseline y probe sin control negativo no prueba causalidad (puede ser contenido dinámico como relojes o tokens CSRF); exige siempre `[C]` control negativo y nonce único para `triple_causal_ok`.
- En respuestas de autenticación, un `200 OK` con formulario `<form>` o redirección `/login` sin cookie nueva ni marcador post-auth nunca equivale a acceso válido: `diff_probe` delega en `regression_harness.classify_auth_response` para separar `AUTH_VERIFIED`, `CLEAN_REJECT`, `LOCKOUT_OR_THROTTLE` y `AMBIGUOUS_200_LOGIN_REDIRECT`.
- Cualquier esquema distinto de `http://` o `https://` falla cerrado con `RuntimeError` antes de resolver ni conectar.

## Historial versión
v1 (2026-12-22): creación de `resources/scripts/http_workbench.py` y documentación operativa R48 en `resources/recipes/KB-HTTP-01.md`.
