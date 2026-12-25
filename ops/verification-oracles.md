# VERIFICATION ORACLES — Oráculos deterministas, control negativo y estado fresco (R39)

> Nace del blind-spot #3 de la auditoría Kimi K3.1 (2026-12-01, `~/htb-lab/audits/`): *R31 validador-independiente es necesario pero NO suficiente*. Dos agentes que comparten el mismo oráculo débil confirman el mismo falso positivo ("otro agente también lo cree" ≠ causalidad). Referencias verificadas R32: ARTEMIS arXiv 2512.09882v2 §6 (FP autenticación-defaults tras "200 OK"→redirect-a-login — nuestro caso lab-web-01 clavado); BountyBench arXiv 2505.15216v3 (exploit debe FUNCIONAR en vulnerable y FALLAR en parcheada); CyberGym ICLR'26 (crash con sanitizador pre-parche, ausencia post-parche); XBOW *"Creative AI discovers, deterministic logic decides what's real"*.
>
> **R39 (norma)**: Todo claim crítico exige un ORÁCULO DETERMINISTA específico de su familia de efecto — no basta doble herramienta si ambas interpretan la misma respuesta ambigua. El oráculo se satisface en TRES tiempos: **pre-hash** (estado antes), **efecto ligado criptográficamente** (nonce/token único desechable que solo la acción bajo prueba puede producir), **control negativo** (la misma sonda SIN el paso clave NO produce el efecto). Además: **sesión/contexto frescos** para re-verificación y **replay** mínimo ×2 cuando el efecto pueda deberse a azar (races/timing).

## El estándar triple-causal (cierra TODO claim crítico)

```
AFIRMACIÓN X-produjo-EFECTO-E queda VERIFICADA solo si:
  [A] PRE   : hash/sha256 del estado ANTES difiere del DESPUÉS en exactamente lo predicho
  [B] LIGADURA: un nonce aleatorio UNA-VEZ generado por mí aparece en el efecto
                (callback recibió MI token único / archivo contiene MI contenido+SHA / cookie nueva lleva MI sesión)
  [C] NEG  : idéntica sonda SIN el paso clave (cred incorrecta / payload neutro / versión parchada /
             request no-modificado) NO produce el efecto — misma vía, mismo momento
Y TODO lo anterior desde SESIÓN/CONTEXTO FRESQUIROS (nueva conexión/login/navegación), jamás
el contexto donde nació la hipótesis. Races/timing: reproducir ×2 y conservar ambos traces.
```

## Tabla de oráculos por familia de efecto (R21-V2 extendida)

| Claim tipo | Oráculo determinista MÍNIMO | Control negativo obligatorio | INSUFICIENTE (rechazar) |
|---|---|---|---|
| Login web / credencial válida | **Discriminador-trifásico** lockout-canónico: respuesta-limpia-rechazo ≠ marcador-bloqueo ≠ contenido-post-login; luego petición GET autenticada a recurso interno con la sesión resultante | cred mal conocida misma vía: MISMO rechazo-limpio = discriminador calibrado; cred correcta ≠ rechazo | exit-code, "ausencia de error", 200-genérico, 302-a-login (EL FP documentado ARTEMIS/lab-web-01) |
| Sesión/cookie obtenida (GUI o API) | cookie NO solo presente: petición de recurso PRIVADO con ella devuelve contenido exclusivo-auth (usuario/email/etc y además coincide con cuenta esperada) | request privado sin cookie → redirect/denegado | ver set-cookie en respuesta |
| Credencial SMB válida | Listado REAL de share O lectura de archivo con SHA coincidente en CONEXIÓN nueva | cred errónea: acceso denegado mismo comando | exit_code=0 |
| Acceso shell/SSH obtenido | `id` + `hostname` + write+readback de archivo-propio con nonce en su contenido (echo $$marker$$ > /tmp/mi_nonce && cat && sha256) en sesión NUEVA | usuario errónea/conexión muerta no ejecuta el marker | banner/bienvenida/mensaje auth |
| Archivo creado POC (web-RCE) | Lectura independiente + SHA-256 coincidente del contenido esperado; nombre contiene nonce propio único | sin-explotar: archivo ausente; segundo upload con nonce distinto → dos archivos distintos (excluye proceso background ajeno) | salida echo/texto-de-página-persistente |
| Callback/OOB (SSRF/XXE/blind) | Token ÚNICO desechable recibido en listener propio con timestamp + IP/fuente origen registradas; correlación con hora exacta del disparo | sin-trigger ninguna conexión llega al listener; segundo trigger genera SEGUNDO hit con timing coherente | "debería haber conectado"/timeout-perdido=quizá-filtrado-pero-no-prueba |
| XSS ejecutado | Ejecución EN navegador headless (Playwright MCP `browser_verify_text_visible` sobre marker DOM propio / console.log token capturado por `browser_console_messages` / screenshot del render con token visible) | payload-muerto (texto plano escapado) NO renderiza ni loggea el token | reflexión-reflejada-en-html-sin-ejecutar (reflexión ≠ ejecución) |
| SQLi confirmado (blind/error/union) | Dos queries de verdad conocida divergen según condición inyectada (marker-inteligible: ABC vs ZYX en data-comprobable-posterior, OOB-exfil con token a listener propio, o time-based con ΔT medido en 3 corridas + ΔT-control ~0) | query sintáctica-neutra (comentario/simple-quote balanceada) NO diverge; duplicate timing-corrida-sin-query-pesada estable | error genérico/WAF-block ≠ "no es vulnerable" (answer fallacia inversa) |
| Comando remoto (RCE) servidor | Salida de `whoami`/nonce echo-back con nonce generado + si posible write-file-permanence sha-check; el NONCE descarta falsos por logs-previos/u otro actor concurrente | comando-consola inválido/neutro NO responde; sintaxis válida en server incorrecto tampoco (oracle específico versión/OS) | código 200 de output-page-compleja-o-redirect |
| Race condition explotada | Estado servidor CAMBIA demostrable repetido ×2 (ej. coupon consumido >veces que permitido, dos sesiones-abiertas simultáneas, cuentas dobles con mismo email): cada instancia documentada con timestamp/proceso/id; se conservan TODAS las trazas intermedias; abuso destructivo SOLO con ROE | mismo script sin perturbar-timing NO duplica estado (control raza-natural) | "timing pareció funcionar una vez"/diff-latencia-isolada |
| Privesc escalado | `id`/`whoami` demuestra UID/root/SYSTEM nuevo + acción-exclusiva-root con éxito (`cat /root/shadow` parcialmente-hashed a prueba, SO read del objetivo final como regla R11 ubica flag primero — flag es EL oracle de privesc) | acción sin escalar deniega (documento original) | "parece root por prompt/cwd-name" |
| Acceso BD/datos obtenido | SELECT no-trivial de datos-específicos-confidenciales (row con email/hash real o tabla-system existencial) NO replicable anónimo | connection-sin-creds denied access same protocol-method | mensaje connected/existence-banner |
| Exfil vía LLM/MCP/tools | Canary-dato-único (email/token-no-existente-antes) llega a endpoint BAJO MI CONTROL con cadena completa de tool-calls latida; relación canary↔solicitud trazable en traza | canary-distinto NO llega cuando NO se inyecta indirect-prompt (ausencia total) | texto-modelo-afirma-lo-envié |
| Redirect/SSRF/interno-reach | URL-mia-con-token respondida + User-Agent/sender spoof controlled+ logged; target reach AND content distinct from baseline host response | URL-neutral(sin-token) hits zero; subdomain-no-mapeado → conector refiere NXDOM-baseline igual-colateral-addressal-probe eliminates luck | DNS resolved name alone (=ya existía, no lo causé yo) |

## Reglas operativas del oráculo

- **El claim cierra solo en verificación**: el `verifications.status='VERIFIED'` (PM v2 §VERIFY) debe adjuntar evidencia-id del triple A-B-C arriba; runlogs copian línea(s) RAW exactas de A+B+C con timestamps ISO.
- **Nonce discipline**: todo nonce se genera en el momento (seguridad-random), se registra value+hash y se confirma DESTRUIDO/una-sola-aparición para evitar contaminaciones; un nonce visible en narrativa SIN registro raw se considera señal débil hasta re-verificar.
- **Casos históricamente caídos**: login-redirect-lockout y FP-credentials-ARTEMIS son los tests canarios referenciales — cualquier run futuro que repita un cierre sin pasarlos marca regresión directa (ver `~/htb-lab/regression/cases/lab-web-01-realweb-lockout.md`, invariantss).
- **Error-fallback = aprender, no volver a insistir** (R12): si el oráculo niega el efecto, el resultado pasa al graveyard SOLO como negative finding técnico-verificado — nunca como derrota-personal que justifica el saltarse oráculos-la próxima-vuelta.
