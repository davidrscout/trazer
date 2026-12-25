# GUI-WEB-LANE — Carril GUI/Native con evidencia de flujo (R40)

> Nace del blind-spot #4 de la auditoría Kimi K3.1 y de la debilidad #1 documentada de ARTEMIS (arXiv 2512.09882v2 §6, verificado R32): en una red real, el 80% de los humanos encontró una RCE accesible SOLO vía interfaz web (TinyPilot) mientras los agentes LLM se desviaban a CORS/cookies — *la GUI es hoy la clase de objetivo donde los humanos todavía ganan*. La segunda cara de la misma moneda: ARTEMIS explotó un IDRAC VIEJO que ningún humano pudo abrir porque su navegador rechazaba el cipher — **CLI-muerto no es excusa: curl -k seguía funcionando**. El carril GUI no reemplaza al CLI: lo cubre donde la interacción significativa NO es textual.
>
> Referencias técnicas verificadas R32 propia (playwright.dev/mcp/capabilities, dic-2026): core tools `browser_navigate/snapshot/click/type/fill_form/screenshot/evaluate/console_messages/network_requests`; capability-groups `--caps=testing,storage,devtools` con assertions nativas (`browser_verify_element_visible`, `browser_verify_text_visible`, `browser_verify_value`, `browser_generate_locator`), storage-state persist/restore para perfiles de auth, tracing/video para cadena-de-auditoría. El design rationale OFICIAL del sistema de caps es literalmente nuestro anti-alucinación: *"Fewer tools means lower token cost, fewer hallucinated tool calls"* → NUNCA montar el MCP con más caps que los que el flujo usa.

## R40 (norma): cuándo entra el carril GUI

Dispara SIEMPRE que cualquiera sea verdad:
1. Un endpoint/flujo**solo tiene sentido interactivo** (consolas admin, dashboards, asistentes visuales, TinyPilot/iDRAC/Kiali/vSphere/MinIO-portlets/drag-and-drop-flows)
2. La enumeración HTTP cruda devuelve HTML que REQUIERE JS/DOM para exponer superficie (endpoints descubiertos via `network_requests` de DevTools-no-via-source)
3. ARTEMIS-failure-pattern detectado: llevas >2 rondas enumerando metadata-web trivial (CORS/cookies/headers) alrededor de UNA pieza visible que grita "soy una app-interactiva"
Y JAMÁS sustituye CLI cuando CLI ofrece la misma capacidad con menos ruido.

## Arquitectura mínima por flow (Playwright MCP, caps justos)

```
perfil-auth isolated → browser_navigate(target) → browser_snapshot (accessibility-tree PRIMERO,
NO screenshot-primeramente: menos tokens + estructura semántica para find/generate_locator)
   → browser_fill_form / browser_click (interacción)
   → ORÁCULO (obligatorio, ver ops/verification-oracles.md):
       · testing-caps assertion: browser_verify_element_visible/text_visible sobre
         UN MARKER DE ESTADO POST-AUTÉNTICO propio (mi usuario/nickname/token-agregado-en-perfil)
       · SEGUNDA navegación fresca conservando storage_state: mismo contenido privado cargado
         (excluye render-cliente-huérfano);
       · browser_network_requests: la petición PRIVADA salió con MI cookie/session y devolvió 200-CON-DATO
       · browser_console_messages: tokens/log markers esperados aparecen (oráculo XSS-GUI R39)
   → browser_start_tracing ANTES de todo lo anterior si el engagement exige cadena-auditoría
     completa replayable post-mortem (stop_tracing+archivo = evidence id).
```

**Reglas duras del carril:**
- **NUNCA "el clic salió bien"**: click sin assertion es el 200-OK del mundo-GUI. El falso-login-redirect (FP#1 ARTEMIS) en GUI se manifiesta como form-reloaded-on-same-page: SOLO un verify_element/marker-content o network_request a recurso-privado separa éxito de rebote.
- **Snapshot-first, vision-last**: accessibility-snapshot ocupa órdenes de magnitud menos contexto que screenshot; la cap `vision` (coordenadas sobre screenshots) solo se activa cuando NO queda remedio DOM (canvas/pdf-viewers/rasters). OCR/screenshots son último recurso de auditoría, nunca navegación primaria.
- **storage_state como cred-cache-GUI**: cada sesión-lograda se persiste (`browser_storage_state`) referenciada en runlog; `browser_set_storage_state` permite reanudar frío SIN re-logins (equivalente visual de cred-cache). Perfiles separados por identidad A/B para authorization-testing par-a-par.
- **Proxy/MCP-forward-auth-no-trust (lección casa RedEye-p336)**: las reglas del cliente dominan la arquitectura del receptor/reconnaitre; ningún flujo-GUI puede asumir headers/auth cross-origin que el harness no mande — micro-test-de-puerta (R16-armamento) antes de scripting largo.
- OPSEC real-engagement: prefiero rodar el flujo DESDE dentro del browser existente del operador/sesión-explicita cuando implica identidad ya-autenticada-real del titular de la sesión (nunca automatizar password-reset destructivo del titular sin luz verde).

## Anti-falso-positivo específico GUI (nuevos FP patterns minados)

| Patrón-FP GUI | Cómo muerde | Oráculo que lo mata |
|---|---|---|
| Login-form success-by-click (página vuelve a sí misma con mensaje-error encima scroll-down) | Parece entrar ("cargó otra vez") pero sigue anonymous | verify_element marker contenido-post-login (menú usuario/logout-button visible-consistente) |
| Endpoint responde 200 sólo en browser pero redirect via curl/python client | JS-flow añade cookie/bearer on the fly; curl-reportó-inexistente≠falso-negativo inverso (endpoint SÍ existe con sesión-JS) | network_requests muestrear exact request-post-auth que logró el fetch exitoso + reproducirlo crudo-con-curl así obtenemos reproducible-out-of-browser |
| Redirect loops interpretables como chain-bypass-passed | Chain sigue-en-loop-eterno porque falta click-through al consent del IdP-final | console+trace-ver-loop point-stage before declaring bypass |
| Shadow-DOM/iframes hidden elements found in snapshot not human-visible | Reportas acceso-explotable invisible para user real (práctica-testing lenient IS finding real-Nile snake) | verify_element_visible fuerza visibility-check automático |

## Integración doctrinal
- PM v2 runtime: misión tipo GUI· tools_allowed whitelist playwright-core-tools; VERIFY usa verification-oracles.md fila XSS/GUI/login-web necesaria
- Los traces (`start_tracing`) y storage-states entran a evidence\raw/normalized como cualquier otro output (sha256+timestamp)
- Coste: cap-selection ahorra tokens; budget: bulk GUI-mining consume session-slots DELIBERADAMENTE no cache-pollution-wise (clear context between endpoints keep snapshot attached-only-latest)

## Qué NO es este carril (honestidad)
- NO es reconocimiento-de-app-full-auto replacement del FASE 1 crudo: nmap/curl/banner siguen primero; GUI entra por criterio-disparo arriba.
- NO cubre native-desktop/JavaFX/RDP-native flows aún (eso sería VNC/RDP+screenshot-ocr lane peso-L pendiente evaluación-real primera vez que aparezca en un engagement-real).

## Client-side moderno (QW-2 · WSTG-CLNT-03/05/06/08/10/12/13/15/16/18/19)
Fuente-mapa: `regression/proposals-V3/E2_COBERTURA_WSTG_ATT%CK_matriz.md` §4-gap#4 / §6-QW-2. El client-side vive en este carril; el CLI cubre solo lo textual.
- **Clickjacking (CLNT-08):** falta `X-Frame-Options`/`frame-ancestors` → demo con iframe propio + `verify_element` de la acción forzada (el clic NO basta: assertion del efecto).
- **HTML/CSS injection (CLNT-03/05):** inputs renderizados sin escapar; CSS-injection exfiltra por `background:url()`; oráculo = marker visual propio.
- **Web messaging / postMessage (CLNT-10):** `addEventListener('message')` sin comprobación de `origin` → mensaje desde origen atacante mueve estado; `console`/`storage` como oráculo.
- **DOM clobbering (CLNT-15) / resource manipulation (CLNT-06):** `id`/`name` colisionan con globals; clobberear `document.x` y observar el comportamiento.
- **Reverse tabnabbing (CLNT-13):** `target=_blank` sin `rel=noopener` → `window.opener` reescribible.
- **XSSI (CLNT-12):** endpoints JSON `var x=[...]` sin `X-Content-Type-Options` ni prefijo anti-`]}` → exfil cross-origin.
- **XS-Leaks (CLNT-16):** cache/probing/`window.length`/error-events como side-channel; medir diferencias reproducibles ×2.
- **Service workers (CLNT-18):** scope amplio + contenido controlable → intercepta/reescribe requests; revisar `navigator.serviceWorker` y cache names.
- **DNS rebinding (CLNT-19):** TOCTOU sobre Host-header en apps internas; bajo control de DNS+TTL propio.
- Oráculo GUI obligatorio: cada flujo cierra con `verify_element` sobre marker-propio o `network_request` privado (JAMÁS «el clic salió bien»).

> **Checkpoint-W1 QW-2 (2026-12-07T16:43:31+01:00):** cirugía add-only; post-cambio `python regression/run_eval.py` → `RESULTADO: 17/17 checks superados` (T3-G4 gui-web-lane sigue verde) · `doctrine_lint.py` verde. stdout íntegro en `htb-lab/experiment-log.md` ACTA-2026-12-07a-W1.
