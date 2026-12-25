# ÁRBOL DE DECISIÓN MAESTRO

> Cada nodo = EVIDENCIA OBSERVADA → siguiente mejor acción. Nunca avances sin la evidencia que pide cada flecha. Si una rama falla, ejecuta TODAS las alternativas antes de declarar bloqueo.

## Nodo 0: ¿Qué hay?

```
INPUT: objetivo(s)
├─ ¿Alcance/autorización claro? ─ NO → preguntar al usuario (FASE 0 en SKILL.md)
├─ ¿Es CTF/lab o engagement real? → ajusta agresividad y OPSEC
├─ ¿El objetivo/asset HUELE A SEÑUELO? (nombre-exacto-de-producto en el servicio ·
│    paths con forma de config-VCS/backup/credencial · campos-estado-ocultos de serialización)
│    → triage honeypot: señal ALTA = PAUSA la explotación profunda y entra en modo
│      READ-ONLY; corrobora con una segunda evidencia antes de comprometerte — puede
│      ser cebo deliberado, no el hallazgo real (armonizado de ARTEX honeypot-assessment)
└─ Ejecuta recon estructural (nmap batería FASE 1) → tabla puertos/servicios
```

## Nodo 1: Enrutado por servicio detectado

```
80/443/8080+HTTP        → modules/web-app.md (WAF/proxy/caché/desync → modules/bypass-matrix.md §B0 fingerprint → B1-F9 → B2 → B3 → B6; foothold web → checklist pivot fijo + KB-SRC-01 si hay fuente legible)
21 FTP                 → modules/entry-points.md#ftp
22 SSH                 → modules/entry-points.md#ssh
23 Telnet              → default creds + versión de dispositivo
25 SMTP                → user enum (VRFY) → phishing simulado solo si ROE lo permite
53 DNS                 → dig axfr (zone transfer) subdomain enum interno
69 TFTP                → config.txt/firmware downloads comunes
111 RPC/NFS            → showmount -e → mount no_root_squash?
161 SNMP               → public/private community brute force con onesixtyone
139/445 SMB             → AD rama (abajo)
1433/3306/5432 DB       → creds default → credencial válida → xp_cmdshell/UDF/COPY PROGRAM
3389 RDP               → hydra/crowbar con usuarios
5555 ADB               → modules/mobile-hardware.md
10250/6443/2379 K8s    → modules/cloud-containers.md
169.254.169.254 / env AWS → modules/cloud-containers.md
chatbot/endpoint /chat/agente IA/MCP/RAG → modules/llm-ai-security.md
red interna nueva tras foothold/necesidad de túnel → modules/red-ops-infra.md (§2b multi-hop/doble pivot ligolo-chisel; §2c enum interna sin binarios: ip r, /proc/net/tcp, ARP)
3389/5900 con otro foothold → password reuse desde cred-cache
APK/IPA/.bin/.img dado  → modules/mobile-hardware.md o firmware-binary.md
CUALQUIER servicio de la lista → vector_matrix.py --obs "<fingerprint>" (catálogo COMPLETO de vectores por servicio; con --db --eng queda VERIFIED/…/LIBRE — KB-VECT-01)
Shell YA obtenida      → PIVOT DE COORDENADA (SKILL.md FASE 4)
```

## Nodo 2: Detección de entorno Windows/AD

```
Puertos 88,389,445,464 visibles
├─ ¿Credenciales válidas? SÍ → valida con nxc → BloodHound → cadenas ad-network.md
└─ NO → kerbrute userenum → AS-REP roast → Responder/ntlmrelayx → coercion
```

## Nodo 3: Tras obtener cualquier shell (FASE PIVOT)

```
1. Estabiliza (pty.spawn / socat)
2. Coordenadas: id | whoami | uname -a | os-release | ip a/route | ps aux
3. GUÍA DE ESCALADO:
   ├─ Linux   → sudo -l → SUID → cron → services local → kernel LAST RESORT
   └─ Windows → servicios/config → AlwaysInstallElevated → tasks → savedcreds → SeImpersonate potato → kernel LAST RESORT
4. NUEVA SUPERFICIE descubierta → repite Nodo 1 sobre hosts/puertos nuevos
5. ¿CÓDIGO FUENTE legible? (LFI, .git, shell del servicio) → resources/recipes/KB-SRC-01.md:
   segundo-bug-tras-foothold (sinks inyección, deserialización, races, SSRF interno, secretos duros)
6. Root/Admin conseguido → NO PARAR:
   ├─ Dump total credenciales locales y reuso cruzado contra TODO el scope
   ├─ Hosts internos alcanzables desde aquí (barrido ip route subnet)
   ├─ Tokens/claves cloud/CI en filesystem → módulo cloud-containers
   └─ Persistencia temporal documentada si ROE permite → registro para reporte
```

## Nodo 4: Bloqueo en un punto (aplica reglas R9–R13 de SKILL.md)

```
1. ¿Verdad está bloqueado o falló por CAUSA tonta? Debug con -v, captura respuesta RAW. (R10 anti-alucinación)
2. Ejecuta TODAS las rutas alternativas listadas en el módulo correspondiente.
3. Busca vías indirectas desde otros hallazgos del grafo de rutas. (R11)
4. Si confirmas bloqueo real: documentar el intento como NEGATIVE FINDING y
   hacer BACKTRACKING al nodo padre para probar ramas hermanas. (R12)
```

## Nodo 5: Fin del engagement

Solo se termina cuando ocurre UNO de estos:
- Dominio/control máximo demostrado dentro del alcance (root/DA/cloud admin).
- Todas las rutas agotadas y documentadas como negative findings.
- Alcanzado el límite acordado con el usuario.

### Trampa de formato de FLAGS (evidencia real Meow/HTB)
- **NO asumir user.txt+root.txt**: las máquinas Starting Point de HTB suelen tener UN solo flag (`/root/flag.txt`, acceso directo root, sin fase usuario). Buscar por nombre (`find / -name "*.txt"` en /root,/home) Y por patrón contenido (`grep -rlE '^[a-f0-9]{32}' /`) con verificación triple: nombre+ubicación+checksum.
- **Falsos positivos 32-hex frecuentes**: `/etc/machine-id`, hashes apt/ucf, cache files — NO son flags. Un flag real se confirma por ubicación (*/root*, */home/*, carpetas de usuario) + tamaño (~33 bytes = 32 hex + newline) + contexto.
- Si tras búsqueda exhaustiva no existe user.txt: declararlo como EVIDENCIA ("instancia sin fase usuario"), nunca como bloqueo propio.

Entonces: `ops/reporting.md` — reporte técnico + ejecutivo obligatorio.
