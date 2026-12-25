# KB-SRC-01 — Auditoría de código fuente: el segundo bug tras el primer foothold

Estado: ⚠️ UNVERIFIED(pendiente) | Origen: brecha HTB Insane/Pro (white-box mid-black-box) | Fecha-prueba-positiva: pendiente de primer engagement real

> Nace de la brecha detectada en labs Insane/Pro: tras el primer foothold (LFI, `.git` expuesto, upload, RCE) se tiende a CREER que "ya está la máquina" y se deja de leer el código. El segundo bug casi siempre vive en el código: el LFI te dio la fuente, la fuente te da el RCE/admin/root que el black-box nunca encuentra.

## ¿Cuándo? (señal-disparo exacta una-línea)

Cuando ya posees (o puedes leer) el código fuente de la app: LFI que devuelve `.php`/`.py`, `.git`/`.svn` expuesto (`git stash`/`git log -p`), shell de servicio con lectura de `/var/www`, o repo clonado en el foothold.

## Precondiciones verificables

- [ ] Hay UN path de fuente confirmado legible (pegar la salida que lo prueba: `curl` del LFI, `git log`, `ls` del dir).
- [ ] Se sabe el stack exacto del repo (composer.json / requirements.txt / pom.xml / package.json) — alimenta el fingerprint de `resources/patterns-library/`.
- [ ] El repo se copia o indexa ENTERO (no se audita a ojo archivo-a-archivo): `git clone`/`scp -r` o `tar` + listados.

## Ejecución exacta (orden fijo, comandos tipados)

```bash
# 0. Inventario del stack y de las rutas de código (5 min, siempre primero):
cat composer.json requirements.txt package.json pom.xml 2>/dev/null | head -50
grep -rn 'eval\|system\|exec\|popen\|shell_exec\|passthru\|subprocess\|os\.' --include='*.php' --include='*.py' . | head -30

# 1. Command/SQL injection en sinks del código (grep de sinks, no de inputs):
grep -rnE '\b(system|exec|passthru|shell_exec|popen|proc_open|subprocess|os\.system|Runtime\.getRuntime)' .
grep -rnE '\b(query|cursor\.execute|mysql_query|->where|raw)\s*\(' . | grep -i '\$'   # concatenación en queries

# 2. Deserialización / parseo de estructuras (clases propias = bug clásico):
grep -rnE 'unserialize|ObjectInputStream|readObject|yaml\.load|pickle\.load|Marshal\.load|json_decode.*true' .

# 3. Race conditions: operaciones check-then-act sin lock/transaction:
grep -rnB2 -A2 'if.*(exists|count|SELECT).*' . | grep -iA2 'insert\|update\|create'   # leer a mano lo que salga

# 4. SSRF interno + secretos duros en el código:
grep -rnE 'curl_init|file_get_contents\(\s*\$|requests\.get\(\s*\$|urllib|http\.client' .
grep -rnEi '(password|passwd|secret|api_key|token)\s*[=:]\s*['"'"'"][^'"'"'"]{6,}' . | grep -v example

# 5. Template/eval dinámico (SSTI y RCE por plantillas):
grep -rnE 'render_template_string|Template\(|Twig|eval\(|Function\(' .
```

Cada hit se VERIFICA con su PoC ejecutado (R1/R2), no se reporta por existir el grep.

## Parser/salida esperada (formato + ejemplo REAL pegado de logs)

Salida = tabla `archivo:línea | clase-de-bug | PoC-ejecutado | impacto`. Ejemplo de formato (pendiente de primer log REAL):

```
app/upload.php:41 | command injection (exec("convert "+$name)) | bash -c 'id > /tmp/pwn' → uid=33 www-data | RCE
config/settings.py:12 | secreto duro (DB_PASSWORD en repo) | login con credencial del repo → panel admin | acceso
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39 fila correspondiente

El recipe funcionó si del código se deriva AL MENOS UN hallazgo nuevo verificado con PoC propio (archivo/efecto con marca única) que el black-box no había dado. Fila R39: `[A] pre-hash/diff` del efecto + control negativo (misma petición SIN el paso del código no produce el efecto). Si el repo entero no produce nada verificable → negative finding documentado (el código estaba limpio o el bug vive otra parte).

## Gotchas/confusiones (CONFUSIONES minadas)

- ⚠️ `git log -p` a veces revela la fix del bug ANTES de verlo en el código actual: auditar el working tree, no el historial (el historial es para secretos y para "qué se tocó cerca").
- ⚠️ Repos con vendor/ node_modules/: excluir del grep (`--exclude-dir=vendor --exclude-dir=node_modules`) o el ruido tapa los hits propios.
- ⚠️ El secreto duro en el repo NO es credencial válida hasta probar el login (R2): hashes de la DB del paso anterior del checklist `web-app.md` ≠ password del repo.
- ❌ No confundir "hay un eval en el código" con RCE: el eval puede estar dead-code; verificar que la ruta lo alcanza desde una request.
- ⚠️ Si el fuente se lee POR LFI una línea/página a la vez, primero montar el repo completo (LFI + `php://filter`/`tar` sobre el dir o `git clone` desde el propio foothold); auditar a fragmentos pierde los bugs de cruce entre archivos.

## Historial versión (v1fecha qué-cambió-porqué)

- v1 (2026-12-24): creación. Brecha HTB Insane/Pro: segundo-bug-tras-foothold sin recipe fija. Estado UNVERIFIED hasta primer engagement real que lo dispare (R32: no se rellena por memoria).
