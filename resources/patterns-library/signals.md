# SIGNALS → PATRONES — diccionario de consulta rápida (FASE1 / R16)

> Lookup mental <60s tras recon. Organizado por TIPO DE SEÑAL, no por stack.
> Notación: patrón citado como `stack#patrón` seguido de PRIOR verbatim del stack origen.
> Cero invención: cada fila es trazable a un archivo en `stacks/`. Ver README.md para orden de consulta e integración con R16/R17.

---

## 1. PUERTOS Y SERVICIOS

| Señal observada | Patrón | Prior |
|---|---|---|
| Puertos 88/389/445/464 abiertos; LDAP anónimo permitido; NULL session SMB (`\\host\IPC$` cred vacía); LLMNR/NBT-NS activos | `ad-fullchain#asreproast-anon-userenum` | 0.75 |
| :6379 redis-server sin auth o pass débil; `/etc/redis/redis.conf` legible (`requirepass`, `dir`, `dbfilename`) | `linux-services#redis` | 0.7 |
| :5432 PostgreSQL local/LAN; `psql -U postgres` sin pass; creds `.env`/config app | `linux-services#postgresql` | 0.6 |
| :3306 o `/run/mysqld/mysqld.sock`; creds sueltos en configs PHP (`grep -ri "password" /var/www`) | `linux-services#mysql` | 0.5 |
| `/var/run/docker.sock` rw para tu user/grupo; `docker ps` funciona; `/run/containerd/containerd.sock`; grupo `lxd` | `linux-services#docker-containerd-lxd` | 0.8 |
| :9091 respondiendo página metrics/pushgateway hallada en enum interna | `linux-services#pushgateway` | 0.3–0.5 |
| :8083 connector REST (GET /connectors); RabbitMQ :15672 mgmt guest/guest default; ZooKeeper :2181 sin auth | `linux-services#kafka-rabbit-zk` | 0.2–0.4 |
| Puerto 1099 (RMI registry); nmap reporta `jdwp`/`jdwp-diag` (dt_socket, típicamente 8000-9000) | `web-apps#jdwp-rmi-jmx` | 0.35 |
| Host DROP-firewall (sin RST, timeouts sistemáticos); un puerto ABIERTO perdido por single-pass de portscan | `SC-03` TCP-estocástico bajo DROP P≈0.4/intento: k≥3 pasadas-merge + confirmación ×10 solo-a-hits; JAMÁS reportar rango-entero sin revalidar (receta `KB-PORTSCAN-01`) | 0.80 |
| `WSAEWOULDBLOCK` (10035) / timeout en scanner Windows sobre host DROP | `SC-04` artefacto-cliente: `s.close()` mata connects-pendientes ⇒ 10035 = no-answer, NO «cerrado» (RST-real ⇒ cerrado) — receta `KB-MEDICION-01` | auxiliar |
| `crt.sh` (o índice-CT) devuelve `[]` contra infra fresca pese a SCTs embebidos-servidos | `SC-05` lag-de-espejo ≠ ausencia: handshake-SNI/DNS-propio > índice-público hasta calentar; reintentar URL-canónica | 0.70 |

## 2. BANNERS / VERSIONES / HEADERS

| Señal observada | Patrón | Prior |
|---|---|---|
| Banner Apache-Coyote en 8080/80; 401 realm "Tomcat Manager Application"; creds default/reutilizadas (git leaks, `tomcat-users.xml`, backups) | `web-apps#tomcat-manager-war` | 0.7 |
| Base64 que empieza `rO0AB` (= magic `\xac\xed\x00\x05`); `Content-Type: application/x-java-serialized-object`; puertos JRMP; cookies sesión Java enormes/opacas; traces con `ObjectInputStream.readObject` | `web-apps#deser-java-ysoserial` | 0.55 |
| Stack Java cualquiera que loguea user-input (login forms, search, error pages); log4j-core < 2.17.1 | `web-apps#log4shell-canary-oob` | 0.45 |
| Whitelabel error page; header `X-Application-Context` | `web-apps#spring-boot-actuator` | 0.5 |
| Form aspx con hidden `__VIEWSTATE` gigante; `X-AspNet-Version`; `ASP.NET_SessionId`; banner IIS | `web-apps#viewstate-machinekey` | 0.4 |
| Procesos `convert`/`magick` generados por-request en resize server-side; `/etc/ImageMagick-*/policy.xml` legible — parsear qué coders/delegates permite ANTES de disparar | `linux-services#imagemagick-msl-curl` | 0.3–0.5 |
| AJP 8009 expuesto cuando manager está cerrado (GhostCat familia, verificar versión) | `web-apps#tomcat-manager-war` (confusión activable) | 0.7 |
| Stack Noble-fingerprint (asterisk/pjproject/openssh/nginx/openssl) y hay que rankear CVEs frescas del build | **`stacks-fresh/CVE-refresh_2026-12-06_stacks-telecom-voip-focused.md`** — biblioteca EXTERNAL_CLAIM con ventana-vs-fingerprint y verificación ≤2min; NO es evidencia, entra por R37/gate-fingerprint | refresh-por-stack (conf 30-95 por entrada) |
| Header `Server:` con `~cs`/`+deb`/`~dfsg`/`-2buildN` (p.ej. `Asterisk 20.6.0~dfsg+~cs6.13.40431414`) | `SC-08` build-tag stock = paquete distro-universe congelado, NO «fachada casera»; decodificar build-tag ANTES de adjudicar arquitectura; stock ≠ parcheado | 0.72 |

## 3. ENDPOINTS / RUTAS VISIBLES

| Señal observada | Patrón | Prior |
|---|---|---|
| `/actuator/{env,heapdump,gateway,jolokia,beans,mappings}` abierto | `web-apps#spring-boot-actuator` | 0.5 |
| POST a `/graphql` responde JSON típico; playgrounds/GraphiQL; errores verbose "Did you mean..." | `web-apps#graphql-introspection-batching` | 0.6 |
| APIs `/api/v/*`; swagger.json/openapi.yaml expuesto; IDs secuenciales int o UUIDs consistentes repetidos entre endpoints; respuestas con campos cliente/server-side mezclados | `web-apps#idor-bola-json-quirks` | 0.9 |
| Upgrade `wss://`/`ws://` visible (DevTools WS filter); apps colaborativas/chat/paneles live; token sesión reutilizado tras handshake | `web-apps#websockets-message-injection` | 0.5 |
| Endpoints `/oauth/token`, `/api/v1/login`, `/websocket` DDP en instancia Meteor/Mongo; providers CAS/SAML/OAuth compartiendo colecciones | `federation#nosql-sso-cross-provider` | 0.5–0.7 |
| `/.well-known/matrix/client` revela homeserver base_url; endpoints `/_synapse/admin/*` respondiendo públicamente; tokens prefijos `syt_` (Synapse) / `mat_` (MAS); modo MSC3861/MAS cambia superficie | `federation#matrix-admin-pivot` | 0.4–0.6 |
| `/realms/master/.well-known/openid-configuration` accesible públicamente en vez de internal-only; brute-force probe sin lockout observable; realm Require SSL=external | `federation#keycloak-realm-master-exposure` | 0.3–0.5 |
| Listener HTTP `certfnsh.asp` (Web Enrollment) activo en la CA; también interface RPC ICertRequestW accesible (pre-parche 2022 CU) | `ad-fullchain#adcs-esc8-esc11` | ESC8 0.45 |
| Input/cookie con `O:N:"CLASS":...` o base64 que decodea a eso; `.git`, backups, LFI mostrando `unserialize($user_input)`; directorios `composer.lock`/`vendor/` legibles | `web-apps#deser-php-phpggc` | 0.55 |
| `429` en rutas auth; login+register comparten el cubo; los micro-reintentos lo prolongan | `SC-02` rate-limit-429 compartido-por-IP: al primer 429 STOP-muerto-silencioso ≥15m15s (el silencio vacía el cubo); NO confundir con lock-por-conteo (SC-01) | 0.78 |
| Unicidad-email de registro: `casefold` normaliza pero `dots` NO ⇒ cuentas-paralelas al mismo buzón real | `SC-09` account-confusion (NO bypass-auth): matriz de normalización por-provider (casefold/dots/plus); su severidad depende del flujo-reset (SC-10) — puente D2 | 0.66 |
| App SPA sin endpoint `reset/forgot/recuperar` y register-da-sesión-inmediata (grep-bundle primero) | `SC-10` no presupuestar pruebas-email sin probar que la feature existe; revalidar por-versión | 0.62 |
- Fuzzeados por defecto tras recon web: `/graphql`, `/api/v*`, `/actuator/*`, `swagger.json`, `.well-known/openid-configuration` — cubrir TODOS antes de descartar superficie.

## 4. RESPUESTAS HTTP QUIRKS (redirects, headers raros, param quirks)

| Señal observada | Patrón | Prior |
|---|---|---|
| Respuesta 200 OK a Host malformado/Forwarded spoof en instancia detrás de reverse proxy; URLs embebidas en correos con hostname distinto al real (issuer/OIDC well-known afectados) | `federation#keycloak-proxy-header-injection` | 0.4–0.6 |
| Parámetro SAMLResponse base64 decodificable; `ds:Reference URI="#id"` apunta dentro del mismo doc; firmas delegadas a un parser distinto del consumidor de atributos | `federation#saml-xsw1-xsw8` | 0.6–0.8 |
| Trial de comentario `<!--x-->` dentro del valor firmado produce login distinto al string firmado (diferencias de parser XML entre verificador y consumidor) | `federation#saml-comment-injection` | 0.3–0.5 |
| Proveedor SAML activo con campo cert IdP vacío; LogoutRequest procesado sin validar firma sabiendo solo el correo | `federation#saml-fail-open-config` | 0.5–0.7 |
| Request `/authorize` sin code_challenge; token endpoint acepta code_verifier aunque /authorize no lo llevó (PKCE downgrade §4.8); metadata publica code_challenge_methods_supported | `federation#oauth-authzcode-injection-pkce` | 0.5–0.7 |
| redirect_uri registrado como patrón/wildcard (`*.site/*`) en vez de exact-match; Location del redirector interno sin fragmento → browser re-ad-junta el original con #access_token hacia dominio atacante; Referer leakage desde callback rico; callbacks sin claim iss (RFC 9207) mezclando dos Issuers | `federation#oauth-redirect-mixup-harvesting` | 0.5–0.7 |
| Apps móviles/desktop confiando solo client_id+redirect públicos; system-browser enforcement ausente en clients legacy/embebidos; display codes QR en pantalla controlable | `federation#public-client-devicecode-phish` | 0.3–0.5 |
| Strings de cliente aceptan objetos JSON como `{"$ne": null}` sin error en endpoint SSO | `federation#nosql-sso-cross-provider` | 0.5–0.7 |
| Query parsers tipo qs (`a[b]=c`), deep-merge handlers; respuestas con campos que nunca enviaste | `web-apps#prototype-pollution` | 0.4 |
| `Authorization: Bearer eyJ...`; tokens también en cookies/localStorage; backend que confía en claims delegados | `web-apps#jwt-claims-table` | 0.85 |
| Latencia NO lineal al duplicar segmentos repetitivos en inputs con regex (emails/slugs/dates) | `web-apps#redos-timing-honesto` | 0.45 |
| `//# sourceMappingURL=` al final de bundles recolectados; `.map` accesible junto al bundle | `web-apps#sourcemaps-leak` | 0.45 |
- Aviso anti-falso-positivo: `${}`/`{{ }}` renderizados también existen client-side (Vue/Angular) — confirmar evaluación SERVER-SIDE antes de llamarlo SSTI/Jinja (confusiones marcadas en `web-apps`).

## 5. PERMISOS / FS / LINUX OBSERVABLES

| Señal observada | Patrón | Prior |
|---|---|---|
| Units con `EnvironmentFile=`/`Environment=` cuyo env-file es escribible por ti (daemon corriendo como root) → LD_PRELOAD hijack; PATH-prepend SOLO si ExecStart lanza script propio con comandos relativos | `linux-services#systemd-envfile-hijack` | 0.5 |
| Unidades `.path` en /etc/systemd/system con `PathExistsGlob=` apuntando a spools/dirs donde puedes escribir | `linux-services#path-units-watchers` | 0.3 |
| `pkexec` SUID presente; reglas polkit customs world-readable en `50-local.d/*.pkla` o JS rules matching acción wildcard (allow_any=yes) | `linux-services#polkit-pkexec-rules` | 0.25–0.45 |
| Entries en crontabs legibles; permisos rw tuyos sobre scripts/target paths llamados; root-job sobre dir escribible con glob `tar/rsync/find *` | `linux-services#cron-wildcard-dash-injection` | 0.55 |
| `%` en crontab es newline — escapar (`\%`) en shells inline; wildcards exigen orden léxico controlable sobre el glob resultante | `linux-services#cron-wildcard-dash-injection` (confusión) | 0.55 |
| `systemctl list-timers`; playbooks/defaults de agentes (ansible, fusioninventory, spamassassin rule-spool) legibles/escribibles | `linux-services#timers-agent-filewatchers` | 0.3 |
| Procesos `gdal_translate`/`gdalwarp` corriendo como root/service en loop; cron spool dirs de raster/vector ingesta (`*.vrt`, `*.tif.incoming`); env var `GDAL_VRT_ENABLE_PYTHON=YES` exportada (verificar `/proc/PID/environ`) | `linux-services#gdal-vrt-pixel-function` | 0.15–0.35 |
| Procesos `soffice --headless --convert-to` desde inotify-daemons/scripts sobre spool docs entrantes | `linux-services#libreoffice-headless-converters` | 0.2 |
| Homedirs con `.forward` existentes legacy sendmail/postfix smrsh wrappers configured; sieve filters `.dovecot.sieve` deployed filter chains | `linux-services#mail-pipes-forward-procmailrc` | 0.2–0.35 |
| Post-foothold pasivo: `journalctl --since "2024-01-01" \| grep -iE "pass\|token\|cron\|backup\|secret\|key"`; `journalctl -e` aterrizaje rápido — fuente clave de findings para otras cadenas | `linux-services#journalctl-post-exploit-enumerator` | auxiliar |
- CRÍTICA (`linux-services#systemd-envfile-hijack`): `$PATH` NO redirige binarios ya registrados en la unit (PID 1 resuelve absoluto al cargar); solo aplica si la unit lanza script interno con comandos relativos.

## 6. AD / DOMINIO OBSERVABLES (grupos, SPNs, ACLs)

| Señal observada | Patrón | Prior |
|---|---|---|
| kerbrute userenum distingue AS-RC_MANC_ERROR vs PREAUTH_REQUIRED; cuentas con UAC bit DONT_REQ_PREAUTH (4194304) vía LDAP anónimo; LDAP "anónimo" puede estar paginado por MaxPageSize=1000 | `ad-fullchain#asreproast-anon-userenum` | 0.75 |
| Credencial válida obtenida; SPNs en cuentas usuario (MSSQLSvc, HTTP/host, cifs/host); msDS-SupportedEncryptionTypes legible autenticado; hash RC4 (-m 13100) crackea rápido, AES (-m 19700) estructuralmente costoso post-CVE-2022-37966 | `ad-fullchain#kerberoast-completo` | 0.85 (tras cred válida) |
| SMB signing no obligatorio en ≥1 host (`--gen-relay-list` lista no vacía); DHCPv6 sin guarda/WPAD; Spooler corriendo (printerbug); MS-EFSRPC/NRPC paths accesibles (familia PetitPotam) | `ad-fullchain#ntlm-relay-coercion` | 0.80 |
| Plantilla con ENROLL amplio + CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT + EKU flexible Client Auth (ESC1); WRITE_DACL/OWNERSHIP sobre plantilla (ESC4); ACLs débiles sobre contenedores PKI (ESC5) — `certipy find -vulnerable` primero | `ad-fullchain#adcs-matriz-esc1-esc17` | ESC1 0.65 / ESC4 0.45 / ESC5 0.30 |
| EDITF_ATTRIBUTESUBJECTALTNAME2 flag seteado en la CA nivel global (ESC6); ManageCA y/o ManageCertificates otorgados a no-admin (ESC7); issuance-policy ↔ EKU mal enlazadas detectadas con filtro ABUSE-PAI (ESC13); combinaciones raras flags/plantillas sin restricción SAN (ESC14) | `ad-fullchain#adcs-matriz-esc1-esc17` | ESC6/7 0.35 / resto 0.25–0.30 |
| Backup/robo del `.p12` de la CA (tras escalar cualquier ESC previo) → forge certs offline indefinidamente, sobrevive resets de credenciales | `ad-fullchain#esc17-golden-certificate` | maxima persistencia |
| ms-Mcs-AdmPwd legible por grupo amplio (edge ReadLAPSPassword en BloodHound); gMSA con msDS-GroupMSAMembershipGroup/LegacyPassword expuesto o grupo lectura excesivo | `ad-fullchain#laps-gmsa-abuse` | LAPS 0.60 / GMSA 0.45 |
| unconstrained: UAC TRUSTED_FOR_DELEGATION (524288) filtrado en DCs; constrained: msDS-AllowedToDelegateTo poblado (SPN targets S4U); RBCD: edges AllowedToActOnBehalfOf... derivados de GenericWrite/GenericAll/Owner sobre computer objects | `ad-fullchain#delegaciones-unconstr-constr-rbcd` | constr+RBCD 0.65 / unconstr 0.50 |
| MachineAccountQuota > 0 sobre rootDSE config NC; DNS scavenging lento o deshabilitado | `ad-fullchain#maq-spndns-abuse` | 0.60 |
| Edges BloodHound WriteGPLink / AddSelf(GPLink) / OwnGPO; OU-Gpo-Link topology con permisos parciales de edición; SYSVOL XML con atributo cpassword legacy (sin KB2928120) | `ad-fullchain#gpo-abuse-cpassword-roguegpo` | 0.55 |
| Rights DS-Replication-Get-Changes-All sobre un DC (edge GetChangesAll); membresía Domain Admins/DCs; claves krbtgt actuales o historial accesibles | `ad-fullchain#dcsync-golden-diamond` | DCSync 0.70 / Silver 0.55 / Diamond 0.30 lab |
| Trusts enumerables (nltest trusted_domains); trustAttrs WITHIN_FOREST, FOREST_TRANSITIVE, QUARANTINED; SIDHistory poblado (artefacto migraciones ADMT); ForeignSecurityPrincipals con SIDs externos resueltos; creds reutilizadas entre dominios del bosque | `ad-fullchain#cross-trust-sidhistory` | 0.30 labs / 0.20–0.40 prod |
| Hash de service account crackeado post-Kerberoast | `ad-fullchain#silver-ticket` | 0.55 |
| Eventos 4769 con etype RC4 visibles | `ad-fullchain#kerberoast-defender-side-signal` | defensa/detección |
- Anti-corrupción de señales AD: userenum válida ≠ credencial válida (usarla como spray causa lockouts); objeto sufijo `$` = gMSA/machine; rotar krbtgt UNA vez deja Golden vivo; hijo moderno NO hereda Enterprise Admins automáticamente; ESC "vulnerable" reportado por certipy necesita verificación ENROLL real del usuario.

## 7. APP-MODERNA SEÑALES (JWT/SAML/chat/runners/integraciones)

| Señal observada | Patrón | Prior |
|---|---|---|
| JWT header/payload decodable: revisar alg/kid/jku/exp/rol — probar tabla completa: alg:none · RS↔HS confusion · kid path traversal/injection · jku/x5u URL propia · claims sin validar · weak secret HS256 crackeo offline jwt_tool/hashcat | `web-apps#jwt-claims-table` | 0.85 |
| Dos cuentas propias A/B disponible para tests; métodos alternativos PUT/PATCH/DELETE aunque frontend solo use GET; impact real en mutaciones transferencias/direcciones/roles | `web-apps#idor-bola-sistematico` | 0.9 |
| JSON quirks probes: HPP (`?a=1&a=2`, separators `;` PHP); duplicate keys JSON (JS/chrome guardan último, Python/ruby primeros); type juggling PHP `"0e123"==...` magic hashes md5("240610708")="0e..."; mass assignment patchear role/isAdmin que el frontend nunca envía | `web-apps#json-quirks-typejuggling-massassignment` | 0.9 |
| Panel admin con plantillas editables (CMS/headless, email templates, PDF generators); delimitadores visibles `${}`, `<#assign>`, `$class`, `#{}` renderizados aritmética 49; traces con freemarker/velocity | `web-apps#ssti-engines-java-jinja` | 0.5 |
| Traceback Werkzeug completo en prod (DEBUG=True); error pages Django filtrando settings/paths; cookie Flask `eyJ...` ItsDangerous; fuente expuesta con `eval()`/`exec()`/pickle firmado; `/console` Werkzeug accesible (PIN vía LFI/traces previos + algoritmo get_pin_and_cookie_name versión EXACTA vía túnel/SOCKS) | `web-apps#flask-django-misconfigs-werkzeug-pin` | 0.45 |
| Cualquier file upload funcional; mensajes de error revelando qué eje del filtro falló (extensión vs content-type vs validación imagen) — probar extensións olvidadas `.phar .phtml .php5 .shtml` ANTES de lo clever; exif polyglot; phar:// stream wrapper vía file_exists/is_dir; `.htaccess` AddType; filename `../../public/shell.php` traversal | `web-apps#upload-filters-bypass-matrix` | 0.8 |
| Cadena prefijo distintivo GR1348941 visible en HTML/JSON del repo (Settings-CI/CD), screenshots, logs viejos, issues/wiki/pastes tutoriales olvidados; `glrt-*` vive en config.toml del host runner; audit event `ci_runner_registered` trae author_class=CiRunnerTokenAuthor, token truncado a primeros 8 chars, ip_address como única pista | `federation#gitlab-runner-tokens-ci-trust` | 0.5–0.7 |
| Workflows usando label genérico ubuntu-latest para jobs tanto PR-untrusted como prod-deploy; caches compartidos cross-trust; actions externas pinneadas solo por nombre refiriéndose default action source configurable server-side; .runner registration file/reg-tokens en plaintext/volúmenes docker-k8s | `federation#gitea-actions-runner-trust-boundaries` | 0.3–0.5 |
| Copiar storage Slack suficiente file-only read access: `~/Library/Application Support/Slack` mac / `%APPDATA%/Roaming/Slack` win; SQLite Cookies row `d` blob xoxd-; macOS Keychain genérica "Slack Safe Storage" PBKDF2→AES-128-CBC; Windows DPAPI CryptUnprotectData lstrip meta prefixes v10/v11; tokens `xoxc-`/`xoxd-` visibles en Local Storage leveldb records (Snappy-decompress fallback regex); workspaces index revela workspace/team/user IDs | `federation#slack-desktop-cookies-leveldb` | 0.6–0.8 |
| Teams: `%AppData%\Microsoft\Teams\Cookies` + leveldb; IndexedDB leveldb `https_teams.microsoft.com_0.indexeddb.leveldb`; Session Storage guarda JWTs; `storage.json` expone `auth_tenant_users_map` con nombre/email/IP/timestamp epoch auth_time; Google DiskCache thumbnails; Network Persistent State URLs/calidad red/SSID wifi como base64; new Teams WebView2 path distinto (`%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\...\WV2Profile_tfw\IndexedDB\`) | `federation#teams-desktop-plaintext-tokens-alt-api` | 0.6–0.8 |
| Secret compartido Synapse-MAS IDÉNTICO en ambos configs (yaml committed = compromiso capa auth); server_admin ≠ room_admin (power levels altos NO dan Admin API); MAS moderno desactiva minting endpoint | `federation#matrix-admin-pivot-confusiones` | 0.4–0.6 |
- Confusiones críticas cross-tabla: xoxc- sesiones humano-verificadas ≠ xoxb-/xoxp- bot/app tokens server-side (scopes distintos — mezclar produce falsas expectativas); bloquear webhooks por Teams-policy NO detiene atacante crear SU PROPIO channel/webhook (Compass Security demostrado); bloquear Graph API pública NO afecta ruta interna `amer.ng.msg.teams.microsoft.com`.

## 8. COMPORTAMIENTO NPC / AUTOMATIZACIONES (bots, integraciones, procesos background)

| Señal observada | Patrón | Prior |
|---|---|---|
| Consumidores abusables de otros servicios: scripts/binary que hacen `curl :9091/metrics \| grep \| xargs ...` sobre pushgateway-data (command-injection secundario real); NO asumir puerto expuesto = RCE inmediato | `linux-services#pushgateway-consumers` | 0.3–0.5 |
| Bots LLM/asistentes integrados responden comandos en canales comunes; apps/bots/conectores instalables por usuarios normales sin gate admin; herramientas n8n/Zapier-style conectadas con OAuth de usuarios; URLs webhook entrantes en canales/configs/plantillas forenses visibles | `federation#integraciones-webhooks-bots-puente-identidad` | 0.4–0.6 |
| Spear-phishing conversacional vía bots existentes: mapear comportamiento NPC-respuesta del bot/asistente de equipo (qué responde, qué ignora, formatos que dispara); exfil encubierta vía funciones nativas del bot/app webhooks propios dentro del mismo tenant | `federation#integraciones-webhooks-bots-puente-identidad` (cadena) | 0.4–0.6 |
| Covert-channel Teams: atributos value ocultos en cards no visualizados por clients pero SÍ transferidos websocket indexeddb.log — escuchar canal log-file/or-websocket recovery embed fields → data exfil sin tocar message bodies displayed alert-friendly | `federation#teams-plaintext-tokens-alt-api` (covert-channel) | 0.6–0.8 |
| Poll job queue agresivo gana carrera al runner legítimo (loop continuo casi determinista): cada job entrega variables CI (secrets/keys), código+credenciales temporales git/registry descarga, committer metadata → seed payload o robo pasivo sostenido job tras job | `federation#gitlab-runner-tokens-ci-trust` (cadena) | 0.5–0.7 |
| Race window polling sub-segundo: gana carrera determinista sobre ventanas de vida corta (60s hardcoded validForMilliseconds=60000) cuando usuario legit entra por CAS/SAML → token resume robado = sesión víctima incl. admin → escalación vía instalación de Apps (code exec) | `federation#nosql-sso-cross-provider` (variante handler CAS race) | 0.5–0.7 |
| SI acceso admin Matrix (token robado, SQL directo): POST `/_synapse/admin/v1/users/{uid}/login` cuerpo {} acuña access_token que actúa COMO ese usuario SIN contraseña y SIN crear device (persistencia forensic-invisible; valid_until_ms opcional, vacío = sin expiración); GET /_synapse/admin/v2/users enumera todas las threepids (emails) para phishing/pretextos | `federation#matrix-admin-pivot` (cadena post-acceso) | 0.4–0.6 |
| Redis corriendo como root: `dir=/root/.ssh` ó `dir=/etc` + dbfilename=crontab clásico estilo /etc/cron.d; module load RCE como uid de redis requiere redis >= 4 + slaveof connect-back viable | `linux-services#redis` (variantes root) | 0.7 |
| PostgreSQL superuser/pg_execute_server_program: COPY y TO PROGRAM 'chmod u+s /usr/bin/find' → luego GTFOBins find -exec; Warnings en COPY no abortan la fila: verificar conteo | `linux-services#postgresql` (rutas privilegiadas) | 0.6 |

---

## 9. SEÑALES COMPUESTAS — co-ocurrencia que dispara prior (razonamiento senior)

| Combinación de señales | Patrones que entran en juego | Recalcular prior así |
|---|---|---|
| **Cred válida** + SPNs en cuentas usuario + msDS-SupportedEncryptionTypes muestra RC4 aún permitido | `ad-fullchain#kerberoast-completo` | Dispara a ~0.85–0.9 (PRIOR del stack ya es "tras cred válida"); con hardening RC4 off + solo AES, BAJARExpectations y pivotar a otra vía antes de quemar GPU |
| Coercion trigger disponible (Spooler/PetitPotam family erreichbar) + relay targets con signing no obligatorio + HTTP listener `certfnsh.asp` ON en la CA | `ad-fullchain#ntlm-relay-coercion` + `ad-fullchain#adcs-esc8` (nexo) | Relay-then-ESC8 cadena conjunta prior ≈ 0.8; capturar hashes offline vía Responder solo si relay está bloqueado (firmado) — distinguir ambas rutas ANTES de invertir horas |
| WRITE rights reales sobre computer object + MachineAccountQuota > 0 (preflight creación REAL exitoso, no solo número) + DNS scavenging lento/deshabilitado | `ad-fullchain#delegaciones-rbcd` + `ad-fullchain#maq-spndns-abuse` | RBCD path casi determinista hacia target como Administrator@target: crear machine account → write `msDS-AllowedToActOnBehalfOfOtherIdentity` → S4U — prior efectivo ≈ 0.75 |
| Source disclosure de calidad (.git leak, backups, LFI) + sink concreto identificado (`unserialize()` reachable / `__VIEWSTATE` + `machineKey` extraído / SECRET_KEY leakada + `eval()/pickle`) + `composer.lock`/web.config mapa versiones | `web-apps#deser-php-phpggc` / `web-apps#viewstate-machinekey` / `web-apps#flask-django-misconfigs` | Nota final web-apps: **una sola señal previa SUBE el prior efectivo de su cadena UNA categoría completa** — recalcular contra las señales visibles del target, NUNCA contra el promedio. Con las DOS señales completas: cadena casi segura (prior ≈ 0.8+) |
| Escalar cualquier ESC previo + obtener backup `.p12` de la CA (`certipy ca -backup`) | `ad-fullchain#esc17-golden-certificate` | Máxima persistencia (sobrevive resets de credenciales); siempre considerar el paso adicional post-ESC exitoso |
| Foothold inicial host (incluso bajo-priv) + copiable slack-workspaces/Cookies sqlite + unlock factor disponible (macOS Keychain recoverable o Windows DPAPI current-user context) | `federation#slack-desktop-cookies-leveldb` | Con todos los factores: conversión ~0.6–0.8 sostenida → session-cookie flow genera sesiones API válidas NO expiran típicamente → enumeración completa organización con MFA completamente ignorado |
| Foothold host ANY + `%AppData%\Microsoft\Teams\` (classic) O `%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\` (WebView2 new) readable (file-only read-access basta) + defender-confianza colocada en "bloquear Graph API pública" | `federation#teams-desktop-plaintext-tokens-alt-api` | Session Storage JWTs reusable-while-valid llamando internamente API `amer.ng.msg.teams.microsoft.com/*` DISTINTA de GraphAPI pública → acciones CRUD chats/contactos sin pasar por Graph — defenses perimétricas asumen hostname equivocado |
| Documento firmado por el IdP obtenible aunque sea metadata pública/mensaje de error firmado + validación de firma delegada a un parser distinto del que consume atributos (XPath `//Assertion` sin registro XML ID) | `federation#saml-xsw1-xsw8` | Reinsertar firma válida en posición alternativa + colocar Assertion forjado donde lee atributos → prior alta; NO hace falta secuestrar login vivo — metadata firmada pública BASTA |
| SSRF/LFI confirmados en cualquier punto + JDWP/RMI binding solo 127.0.0.1 detectado | `web-apps#jdwp-rmi-jmx` | Por sí solo leftover dev sin valor; CON primitiva de pivote interior → jdwp-shellifier attach → breakpoint java.lang.String.indexOf → Runtime.exec() shell |
| Any foothold repo/config/canal + webhook URLs/integraciones OAuth de usuarios visibles + bots equipos NPC-response mapeado | `federation#integraciones-webhooks-bots-puerteza-identidad` | Una vez foothold humano-API: alta conversión (0.4–0.6 sube a ~0.8) — prohibir webhooks por policy NO detiene canal propio; exfil nativo mismo tenant |
| Root-job cron/timer sobre dir escribible tuyo + comando usa wildcard `*` (tar/rsync/find) + control léxico del glob alcanzable (nombrar deliberadamente ficheros `--checkpoint*` que ordenen antes que payload) | `linux-services#cron-wildcard-dash-injection` | Los tres factores juntos prior ≈ 0.55-0.7; escapar `\%` en shells inline es requisito, no opcional |
| Coercion trigger + DHCPv6 sin guarda + SMB signing OBLIGATORIO en hosts objetivo | `ad-fullchain#ntlm-relay-coercion` (via Responder capture route ONLY) | Sin relay directo, la ruta Responder CAPTURA hashes a crackear offline sigue viva — prior ≈ 0.5-0.6; confundir ambas rutas aquí hace perder horas (CONFUSIÓN crítica del stack) |
| Integer/String prior signal (cred filtrada en config, heapdump encontrado, actuator/env abierto) + cadena Java/Spring/SSTI que exigía auth baja prior | cualquer patrón `web-apps` marca 0.35-0.55 | La señal previa sube prior efectivo UNA categoría completa hasta convertir una cadena de "exige fingerprint fino" en siguiente paso natural |
| **Login form confirmado + respuesta de auth es redirect/200 que vuelve al propio login** | `R36-stupid-first` + discriminador-trifásico | NUNCA interpretar 200/302-a-login como "credencial inválida" a la primera muestra (ARTEMIS arXiv 2512.09882v2 reportó el FP de cred-defaults exactamente así en §6; nuestro lab-web-01 idéntico). Construir discriminador trifásico ANTES de declarar nada: respuesta-limpia-rechazo ≠ marcador-de-bloqueo-por-IP ≠ contenido-post-login. Con lockout por IP: montar poller que distinga bloqueado/rechazado y re-evaluar SOLO en ventana libre. Con lock activo CUALQUIER cred correcta devuelve el mismo rechazo genérico — el estado del lock es la variable dominante, no la credencial |
| Enum exhaustiva sin señal casando priors + divagación entre rutas 🟠 especulativas repetidas | `R18 modo-investigación` + `intel-web#upstream-research` (R37) | Cambio oficial de ROMPER→COMPRENDER *antes* de quemar presupuesto: instrumentar comportamiento del objetivo + differential-testing contra baseline sano mismo stack + lectura dirigida changelogs/commits upstream vía research-agent compartimentado (EXTERNAL_CLAIM jamás evidencia). R37 hace compatible este paso con el modo ciego |
| Login con lock-por-conteo Y/O `429` por rate-limit; `?bloqueado=1` con usuario-testigo inexistente | **AUTH-THROTTLE (`SC-01`+`SC-02`)** dos-sabores del mismo cubo: lock-por-conteo (6ª falla, ámbito-IP, XFF no cuenta, bloqueados no consumen cred) ≠ rate-limit-429 (STOP-silencioso 15m15s). El estado-del-lock es la variable dominante: un «rechazo» puede ser «no comprobado» — oráculo discriminador-trifásico | prior-gate (ver R36/T3-G10) |
| El respondedor devuelve un «contador» correlacionado sospechoso (p.ej. `rport` ~49k-65k) | **`SC-06`** medir-lo-propio-antes-de-teorizar: contrastar contra propiedad-propia (`getsockname()`/seq-local/nonce); el «misterio» suele ser tu-puerto-efímero — clase-H4 | auxiliar |
| Antes de gastar auth-calls para editar/crear identidad, localizar el endpoint en el bundle JS offline | **`SC-11`** endpoint-profile-edit-en-bundle-antes-de-presupuestar (R51 §procedimiento-2): `grep` del bundle primero, cero-presupuesto (n=2) | 0.70 |

---
> Mantenimiento: este archivo NO se edita directamente durante engagements; nuevas señales entran post-mortem vía ciclo Minería (ver README.md protocolo). Si una señal parece huérfana (sin patrón), NO inventarla aquí: reportarla a GAPS en README.md.
