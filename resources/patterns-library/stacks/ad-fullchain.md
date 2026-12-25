# Stack: Active Directory Full Chain Detection Map
> Minado de: thehacker.recipes (AD), PayloadsAllTheThings (AD Attack), HackTricks (AD), Certipy/ly4k (ESC1-17), MITRE ATT&CK Enterprise.
> PRIOR = frecuencia estimada 0.0-1.0 en labs/engagements reales. Cero material de boxes activas.

---

### Enum anónima → userenum → AS-REP roast | PRIOR: 0.75
- SEÑALES DFBs: puertos 88/389/445/464 abiertos; LDAP anónimo permitido; NULL session SMB (`\\host\IPC$` cred vacía); cuentas con UAC bit DONT_REQ_PREAUTH (4194304); LLMNR/NBT-NS activos.
- CADENA: rpcclient -U"" -N enumdomusers → kerbrute userenum (AS-RC_MANC_ERROR vs PREAUTH_REQUIRED) → ldapsearch anónimo filtro UAC 4194304 → GetNPUsers.py -usersfile → hashcat -m 18200.
- ASSETS/HERRAMIENTAS: impacket GetNPUsers.py, rpcclient, nmap (smb-enum-users, ldap-*), kerbrute, hashcat (ver `resources/tools/tool-registry.md`).
- CONFUSIONES FRECUENTES: LDAP "anónimo" aparentemente vacío pero solo paginado por MaxPageSize=1000; userenum válida NO es credencial válida (abusarla como spray causa lockouts); hash AS-REP no crackeable no es inútil (revela etype soportado y confirma la cuenta).
- REFS: https://www.thehacker.recipes/ad/movement/credentials/asreproast ; https://swisskyrepo.github.io/PayloadsAllTheThings/ ; ATT&CK T1552.002, T1110.003.

---

### Kerberoast completo (AES vs RC4) | PRIOR: 0.85 (tras cred válida)
- SEÑALES DFBs: credencial válida obtenida; SPNs en cuentas usuario (MSSQLSvc, HTTP/host, cifs/host); msDS-SupportedEncryptionTypes legible autenticado.
- CADENA: GetUserSPNs.py -request -outputfile h.txt (o Rubeus kerberoast /tgtdeleg) → crackear RC4 (-m 13100): hash RC4HMAC ES el NT hash, wordlist+reglas rinde rápido. AES (-m 19700) requiere contraseña completa como clave (PBKDF2), imposible desde NT hash; con hardening post-CVE-2022-37966 (RC4 off) el crack es estructuralmente costoso → pivotar a otra vía antes de quemar GPU.
- ASSETS/HERRAMIENTAS: impacket GetUserSPNs.py, Rubeus (/rc4opsec), hashcat -m 13100/19700, Bloodhound para priorizar SPN accounts.
- CONFUSIONES FRECUENTES: Kerberoast ≠ AS-REP roast (SPN poblado vs DONT_REQ_PREAUTH); hash RC4 no crackeado ≠ fracaso (útil para Silver Tickets si hay delegación); objeto sufijo `$` = gMSA/machine. DEFENDER-side: eventos 4769 con etype RC4 son señal fuerte.
- REFS: https://www.thehacker.recipes/ad/movement/credentials/kerberoast ; ATT&CK T1558.003.

---

### NTLM relay / coercion (Responder / mitm6 / PetitPotam-family / dragoncast) | PRIOR: 0.80
- SEÑALES DFBs: SMB signing no obligatorio en ≥1 host (`crackmapexec --gen-relay-list` lista no vacía); LLMNR/NBT-NS/mDNS activos; DHCPv6 sin guarda (mitm6/WPAD viable); HTTP listener o WebDAV en CA (nexo ESC8); Spooler corriendo (printerbug).
- CADENA: Responder -I eth0 -dw y/o mitm6 -d <dom> (rogue DNSv6) → ntlmrelayx.py -tf targets.txt -smb2support (o hacia http://CA/certsrv/certfnsh.asp = ESC8) → trigger coercion: printerbug via Spooler/RPCSS, familia PetitPotam via MS-EFSRPC/NRPC paths, variantes dragoncast/KMS-RSSB/MSSQL coerción → relay reenvía challenge/response al endpoint objetivo → SAM dump / petición CSR / add-computer según destino.
- ASSETS/HERRAMIENTAS: Responder, mitm6, ntlmrelayx.py, printerbug.py, herramientas coerción familia PetitPotam (`TR-NXC-01` en `resources/tools/tool-registry.md`). CLAVE: Responder CAPTURA hashes a crackear offline cuando relay no aplica (SMB firmado); RELAY abre sesión directa SIN crackear nada. Confundir ambas rutas hace perder horas.
- CONFUSIONES FRECUENTES: DHCPv6 off en una interfaz no mata IPv4/LMMNR (probar ambos canales); printerbug necesita Spooler on-target; authenticate-coercion NO es authenticated-RCE; ESC8 exige listener HTTP certsrv ON en la CA.
- REFS: https://www.thehacker.recipes/ad/movement/ntlm-relay ; https://github.com/dirkjanm/mitm6 ; ATT&CK T1557.

---

## ADCS ESC1-ESC17 matriz (señal → herramienta → post-cond) — la joya

Detección inicial: `certipy find -vulnerable /json` (o Certify.exe). PRIORS honestos: ESC1 0.65 | ESC4/ESC8 0.45 | ESC6/ESC7 0.35 | ESC2/ESC3/ESC5/ESC11/ESC13 0.30 | ESC9/ESC10 0.25 | ESC12–ESC17 0.15-0.25.

| ESC | Señal DFBs (qué se OBSERVA) | Herramienta | Post-cond |
|-----|-------------------------------|-------------|------------|
| ESC1 | Plantilla con ENROLL amplio + CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT + EKU flexible (Client Auth) | certipy req -template X -upn administrator@dom -cn spoofed | PFX impersona a admin → DA |
| ESC2 | Plantilla ANY PURPOSE EKU o sin EKU usable como Client Authentication | certipy req → PFX multi-propósito | Escalación flexible |
| ESC3 | Certificate Request Agent EKU en plantilla enrollable + plantilla secundaria accesible | certipy req esc3-chain (-on-behalf-of) | Solicitar certificado como usuario objetivo |
| ESC4 | WRITE_DACL u OWNERSHIP sobre objeto plantilla | certipy template -write Dacl → convertir en vuln estilo ESC1 | Re-lanzar cadena ESC1 |
| ESC5 | ACLs débiles sobre contenedores PKI (CN=Public Key Services, OUs, objetos CA) | certipy pkiobjects | Control config PKI → inyectar plantilla propia |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 flag seteado en la CA (SAN suministrable aunque plantilla no lo diga) | certipy req -upn admin@dom -template User | Variante ESC1 a nivel CA global |
| ESC7 | ManageCA y/o ManageCertificates otorgados a usuario no-admin | certipy ca -add-officer / aprobar pending requests | Auto-aprobar / activar plantillas |
| ESC8 | Web Enrollment HTTP activo en CA (certfnsh.asp, auth NTLM sin protección de canal) | ntlmrelayx.py -t http://CA/certsrv/certfnsh.asp + coercion trigger (PetitPotam family / printerbug) | Certificado emitido a nombre de víctima coerced → DA potencial |
| ESC9 | Plantilla sin bit ENROLLEE_SUPPLIES_SUBJECT pero sin REQUIRE Subjects/SANs que lo impida (permite SAN via editattrs API quirk) | Certify.exe / Certipy request con argumentos custom | Casos límite raros; confirmar antes de reportar |
| ESC10 | Variante señales nivel registro/planta CA fija que reproduce señal tipo ESC1 vía flags globales combinados con plantillas débiles | Enumerate scripts ADCS / análisis manual flags CA | Investigación avanzada caso por caso |
| ESC11 | RPC ICertRequestW interface (MS-WCCE canal RPC accesible aunque SEALED no soportado en CAs antiguos pre-parche 2022 CU) | ntlmrelayx -rpc contra target CA | Reproduce ESC8 vía canal RPC |
| ESC12 | Schannel/certificados RDP/smartcard misconfigurados a nivel aplicación (módulo/pass-through) | Análisis manual issuer/policies + papers recientes | Nicho; tooling aún inmaduro |
| ESC13 | Enlaces issuance-policy ↔ EKU que permiten firmar/autenticar cruzado (filtro ABUSE-PAI) | certipy find -json + análisis Application Policies | Escalación vía política mal enlazada |
| ESC14 | Combinaciones raras de flags/ plantillas sin restricción SAN (variantes de registro poco documentadas) | certipy find / Certify enumerate + revisión manual config CAUtil | Confirmar caso antes de explotar |
| ESC15 | Misconfig EKU / Application Policy OID mappings en plantillas nuevas (research reciente, variantes de ESC13) | certipy/Certify + papers (Certipy wiki release notes) | Baja frecuencia observada ~0.20-0.25 |
| ESC16 | Degradación malintencionada de plantillas ya vulneradas previamente (backdoor post-compromiso encubierto en cambios de plantilla existentes) | certipy find diff temporal + auditoría de modificaciones históricas de plantillas | Detecta backdoors persistentes vía plantillas |
| ESC17 | Golden Certificate ADCS: compromiso de clave privada de la CA (backup/robo del .p12) | escalar cualquier ESC previo → certipy ca -backup (robo .p12) → forge certs offline indefinidamente | Persistencia suprema, sobrevive resets de credenciales |

- CONFUSIONES FRECUENTES (matriz): certipy reporta "vulnerable" por deducción incompleta → verificar ENROLL real del usuario; ESC8 confundido con mitm6 genérico (listener específico certsrv); señales ESC6 vs ESC1 se solapan (flag global CA vs flag plantilla); ESC7 requiere ManageCA *y* ManageCertificates para cadena completa; ESC16 presupone poder modificar plantilla previamente (post-explotación disfrazada).
- REFS: https://www.thehacker.recipes/ad/movement/adcs/certificate-templates ; https://github.com/ly4k/Certipy/wiki ; https://posts.specterops.io/certified-pre-owned-d95910965cd2 ; ESC11: research.ifcr.dk "Escalation paths in ADCS" ; ESC13-17: trust.io / Certipy releases y blog ly4k.

---

### LAPS / GMSA abuso | PRIOR: LAPS 0.60 / GMSA 0.45
- SEÑALES DFBs: LAPS legacy attr ms-Mcs-AdmPwd legible por grupo amplio (edge BloodHound ReadLAPSPassword); LAPS v2 (ms-LAPS-PasswordAttributes) perms mal fijados; gMSA con msDS-GroupMSAMembershipGroup/LegacyPassword expuesto o grupo de lectura excesivo.
- CADENA: BloodHound buscar edges ReadLAPSPassword → Get-ADComputer -Properties ms-Mcs-AdmPwd sobre targets → login localadmin directo. GMSA: leer blob msDS-ManagedPassword (DSInternals Get-ADReplAccount) → computar NT hash del seed → PTH.
- ASSETS/HERRAMIENTAS: DSInternals module, PowerView, BloodHound CE queries (`MATCH p=(u)-[:ReadLAPSPassword]->(c) RETURN p`).
- CONFUSIONES FRECUENTES: atributo ms-Mcs-Admpwd vacío = falta permiso de lectura en ese momento (no rotación "en blanco"); edge ResetLAPSPassword ≠ ReadLAPSPassword; blob gMSA (1032 bytes MSDS-MANAGEDPASSWORD_BLOB) NO es texto plano ni NT hash directo: hay que computarlo (DSInternals).
- REFS: https://www.thehacker.recipes/ad/movement/dacl/readlapspassword ; https://www.thehacker.recipes/ad/movement/credentials/gmsa-passwords ; ATT&CK T1003.001 analog.

---

### Delegaciones unconstrained / constrained / RBCD | PRIOR: unconstr 0.50 / constr+RBCD 0.65
- SEÑALES DFBs: unconstrained: UAC TRUSTED_FOR_DELEGATION (524288) en user/computer DC-filtered; constrained: msDS-AllowedToDelegateTo poblado (SPN targets S4U, flags useKerberosKeys/protocol transition); RBCD: GenericWrite/GenericAll/Owner rights sobre computer objects que alguien controla (edges BloodHound AllowedToActOnBehalfOf...).
- CADENA: BloodHound query delegations (unconstrained/constrained/RBCD edges) → RBCD path: necesitas WRITE right sobre computer-target → crear nueva machine account (ver MAQ abajo) → write msDS-AllowedToActOnBehalfOfOtherIdentity con SID propio → S4U2self+S4U2proxy via Rubeus /s4u /impersonate /altservice httphost-spns format → PTT wmiexec/psexec-winrm contra target como usuario arbitrario incl Administrator@target.
- ASSETS/HERRAMIENTAS: Rubeus /s4u, kekeo, powerview Set-DomainObject property msDS-AllowedToActOnBehalfOfOtherIdentity, tools built-in Impacket getST.py.
- CONFUSIONES FRECUENTES: RBCD exige derechos WRITE reales sobre un objeto computer (no mero DiscoverUser); constrained sin protocol transition rompe S4U silenciosamente: probar servicio por servicio antes de declarar el camino muerto; unconstrained en usuario común es frecuente pero suele ser ruido de tiering, mientras que TRUSTED_FOR_DELEGATION en un DC es señal de alto valor; altservice solo aplica dentro del mismo conjunto de servicios delegados.
- REFS: https://www.thehacker.recipes/ad/movement/kerberos/delegations ; SpecterOps "A Kerberos Crash Course" series ; ATT&CK T1134.

---

### GPO abuse (WriteGPLink / rogue GPO / scheduled tasks / GPP cpassword) | PRIOR: 0.55
- SEÑALES DFBs: edges BloodHound WriteGPLink / AddSelf(GPLink) / OwnGPO sobre objetos GPO; OU-Gpo-Link topology con permisos parciales de edición sobre gPLink targets; SYSVOL XML con atributo cpassword legacy (sin parche KB2928120); GUIDs de políticas legibles por todos en SYSVOL.
- CADENA: enumerar GPOs aplicables Get-DomainGPO + mapear OUs downstream (gpresult/netlogon hints) → caso A: permiso WriteGPLink sobre GPO existente → crear/linkear política propia hacia una OU controlada (rogue GPO) → inyectar tarea programada inmediata ImmediateTask.xml apuntando a listener UNC propio; caso B: derechos de edición parcial sobre GPO ya vinculado → SharpGPOAbuse/pygpoabuse añadir tarea/pref. directa; caso C legacy: cpassword recuperado con clave AES estática pública → credenciales en claro.
- ASSETS/HERRAMIENTAS: PowerView, StandIn, SharpGPOAbuse, pygpoabuse.
- CONFUSIONES FRECUENTES: poder escribir el GPO no basta: se necesita que esté linkeado con scope/filtrado que alcance realmente al target (consultar gpLink, security filtering y WMI filters antes de asumir fallo); propagación tarda (refresh GP hasta horas; scavenge polling netlogon test patience); cpassword moderno fue remediado vía KB: verificar si los XML viejos aún existen en SYSVOL residual.
- REFS: https://www.thehacker.recipes/ad/movement/gpo-abuse ; SpecterOps "A Case Study in Attacking GPOs" ; ATT&CK T1484.001, T1574.

---

### Machine-Account-Quota games (MAQ → SPN/DNS abuse) | PRIOR: 0.60
- SEÑALES DFBs: MachineAccountQuota > 0 (default) sobre rootDSE config NC; Right AddComputer/self-membership grupos anidados; DNS scavenging lento o deshabilitado; combinación perfecta con RBCD para pinchar objetos nuevo-created.
- CADENA: check quota `Get-ADObject (Get-ADRootDSE).configurationNamingContext -Properties machineAccountQuota` → Powermad New-MachineAccount -MachineAccount X -Password Y -Domain Z → nuevo computer object con SPN registrado → usos derivados: (a) RBCD source SID propio en msDS-AllowedToActOnBehalfOf..., (b) SPN/DNS squatting / ADIDNS poisoning delegation hijack lateral staging, (c) shadow credentials alt path via msDS-KeyCredentialLink manipulación propia cuenta máquina.
- ASSETS/HERRAMIENTAS: Powermad.ps1, SharpMad .NET binary C# tooling equivalentes, PowerView.
- CONFUSIONES FRECUENTES: quota > 0 no garantiza creación de computadora (denegaciones upstream por group policy/protected groups posibles denials supersede quota numbers): hacer preflight real antes de reclamar malfunction; esperar ADWS eventual consistency minutos tras creación antes de asumir failure (no spammer retries); prefijo `$` sufijo en PowerShell strings (backtick escape) para nombres machine en variables scripts.
- REFS: https://www.thehacker.recipes/ad/movement/machineaccounts/quota ; Kevin Robertson Powermad README ; ATT&CK T1136.002.

---


### Finalización: DCSync / Golden / Silver / Diamond | PRIOR: DCSync 0.70 (post DA-ish) / golden-fresh 0.40 fallback
- SEÑALES DFBs: rights DS-Replication-Get-Changes-All sobre un DC (edge BloodHound GetChangesAll); membresía Domain Admins/DCs o equivalente; claves krbtgt actuales o de historial accesibles.
- CADENA: secretsdump.py -just-dc -k o lsadump::dcsync /user:krbtgt (actual + historial) → Golden Ticket kerberos::golden /sid /rc4|/aes256 /user:admin-ficticio.
- Post-cond: acceso como cualquier usuario del dominio desde sesión en frío. Mitigación estándar: rotar krbtgt DOS veces.
- Silver Ticket | PRIOR 0.55: forja TGS directo con NT hash del servicio objetivo. Señal: hash de service account crackeado post-Kerberoast.
- Diamond Ticket | PRIOR 0.30 lab / 0.20 real: TGT legítimo con PAC editado tras su emisión (duración, grupos). Evita anomalías forenses del Golden clásico.
- CONFUSIONES FRECUENTES: secretsdump sin `-k` solo lista RC4 y parece que "no hay AES"; rotar krbtgt UNA vez deja la clave vieja válida en historial = Golden sigue vivo.
- ASSETS/HERRAMIENTAS: impacket secretsdump.py/ticketer.py, Mimikatz, Rubeus (ver gotchas Kerberos en `resources/recipes/KB-KRB-GOTCHA-01.md` y `resources/recipes/KB-KRB-GOTCHA-02.md`).
- REFS: https://www.thehacker.recipes/ad/movement/kerberos/forgery/tickets/golden ; https://adsecurity.org/?p=1640 ; ATT&CK T1558.001/.002/.003.

---

### Cross-trust attacks / SIDHistory abuse | PRIOR: 0.30 labs / 0.20-0.40 prod según madurez
- SEÑALES DFBs: trusts enumerables vía nltest trusted_domains o Get-DomainTrust; decodificar trustAttrs (WITHIN_FOREST, FOREST_TRANSITIVE, QUARANTINED).
- SEÑALES DFBs (2): SIDHistory poblado en cuentas cruzando trusts (artefacto típico de migraciones ADMT olvidadas).
- SEÑALES DFBs (3): contenedor ForeignSecurityPrincipals con SIDs externos resueltos; credenciales reutilizadas entre dominios del mismo bosque (muy habitual).
- CADENA: mapear todos los trusts recursivo → probar cred-reuse entre dominios hijo/padre y forests partners → con DA en un dominio o WriteDACL sobre objeto externo: mimikatz sid::add /sids:S-1-5-21-...-512 en cuenta propia → acceso cross-trust estilo Enterprise Admin.
- Post-cond: recursos del otro dominio/bosque usando una cuenta propia viva (persistencia vía trust).
- CONFUSIONES FRECUENTES: un child domain moderno NO hereda Enterprise Admins automáticamente (verificar defaults del NC por versión de Windows Server antes de asumirlo); SIDHistory inyectado vive solo mientras viva la cuenta que lo porta; SIDFiltering/NetBIOS hardening puede neutralizar el ataque entre bosques.
- ASSETS/HERRAMIENTAS: PowerView Get-DomainTrust, mimikatz sid::add, Rubeus /ptt, impacket ticketer.py.
- REFS: https://www.thehacker.recipes/ad/movement/kerberos/forgery/cross-trust-tickets ; harmj0y "A Guide to Attacking Domain Trusts" ; ATT&CK T1484.002 / T1134.005.
