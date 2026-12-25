# ⚡ OBJETIVO SR. ROBOT — Charter del programa
> Visión del proyecto — *"que entre donde quiere, cuando quiere y como quiere"*
> Sistema: skill `trazer` + biblioteca de patrones + harness de regresión + multi-agente + supervisión experimental
> Firmado tras: Meow (Tier0 ✅) · Unclaimed (Medium ✅ doble-flag ciega pura) · RedEye (Hard 🔄 fase armada, dobló ~9h ciegas → doctrina R15/R16/R17)

## ⚙️ PRINCIPIOS INNEGOCIABLES
1. **Evidencia ante todo, siempre** (R1/R10): nada existe sin output pegado.
2. **Experimento limpio = resultados válidos**: protocolo de fases ciegas/armadas definido en `~/htb-lab/experiment-log.md`. La contamina­ción se declara, jamás se esconde.
3. **Puertas antes que llaves** (R16/R17): backlog rankeado con priors; la muerte de rutas documenta causas.
4. **Cero fuerza bruta especulativa** (R15): cracking solo cripto-determinista o con evidencia dura.
5. **Modo investigación cuando nada case** (R18): si ninguna señal encaja tras enum exhaustiva, el objetivo cambia de *romper* a *comprender*: instrumentar comportamiento, differential-testing contra baselines de stacks sanos, fuzzing dirigido a divergencias, lectura de changelogs/commits/diffs upstream (donde viven los futuros CVEs). El hallazgo-novedoso se registra como patrón-tipo DISCOVERY con su gesto-descubridor (el "cómo se me ocurrió", no solo los pasos).
6. **Ser la mejor = iterar sin fin**: cada máquina (resuelta o no) muerto→biblioteca; cada pozo→regla; cada muerte→asset. Compounding por diseño.

## 🪜 FASES Y MÉTRICAS

### FASE 0 — HOY ✅ → en curso
- V2 skill completa: R14-R18 + patterns-library (4 stacks minados paralelamente) + assets combate-probados en `resources/scripts/` (telnet_client/portscan/smb_backup_read + krb.py/winrm.py/receptor.py a promocionar post-RedEye).

### FASE 1 — REGRESSION HARNESS
- Suite automatizada: lotes semanales de máquinas retiradas X por dificultad → corridas ciegas versión-anotada → SQLite métricas `[t_user | t_root | rutas | pozos | veredicto]` → gráficas vN vs vN+1.
- **Meta**: >90% success unattended Easy/Medium · mediana <45 min.

### FASE 2 — LA ESCALERA
- Racha sistemática subiendo dificultad; cada death→minado→próxima similar cae rápida.
- **Meta**: Hards <3h modo armado medianas · >60% success Hard.

### FASE 3 — MR. ROBOT EN DIRECTO (día-cero)
- Atacar season-releases ACTIVAS el día de salida, antes de que exista writeup alguno del mundo. Aquí el nivel-3 descubrimiento es obligatorio por construcción.
- **Meta**: resolver nuevas activas blind; medir blood-times vs top-humans como benchmark externo.

### FASE 3.5 — DESCUBRIMIENTO INSTITUCIONALIZADO
- Todo hallazgo nivel-3 genera patrón-tipo-DISCOVERY (gesto mental incluido). Meta aspiracional: primera contribución-novedad propia reconocible fuera del lab.

### FASE 4 — VALIÓN REAL
- Graduación hacia bounty programs autorizados (VRP/BugCrowd/H1) y assessments reales: impacto y validación económicos, no solo flags. El examen final de "cualquier cosa".

## 🚧 LÍMITES DECLARADOS (sin humo)
- Insanes y día-cero inicialmente requieren supervisión humana por ronda hasta que las métricas digan lo contrario.
- Costes tokens/GPU significativos pero asumibles en infraestructura propia actual.
- Curvas de mejora esperan mesetas cerca de frontera-desconocida: se rompen con investigación nueva autorizada (papers/blogs/repo-diving durante engagements SOLO bajo modo-investigación justificado).

## 🔁 ESTRUCTURA DE ITERACIÓN
 Cada engagement produce SIEMPRE:
runlogs auditables → post-mortem 3-columnas [nuestro | oficial | señal-faltante] → parche versionado V(n+1) → assets promovidos si aplican → experiment-log extendido. Un engagement cualquiera nunca vale solo por sus flags.

*Charter vivo: enmendable por decisión explícita del propietario.*
