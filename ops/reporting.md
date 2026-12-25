# REPORTING — Entregable final técnico + ejecutivo

> Un engagement sin reporte NO está terminado. Severidades con CVSS v4; cada hallazgo con evidencia y remediación.
> Cobertura (ATT&CK/WSTG) y re-test viven en `ops/alignment-grids.md` §A/§B y en el punto 7; se adjuntan siempre al anexo.

## Estructura del reporte

1. **Resumen ejecutivo** (1 página, sin jerga)
   - Contexto, alcance, fechas, metodología usada.
   - Postura general de seguridad en 3-5 frases.
   - Top 3 riesgos en lenguaje de negocio (qué pasaría si un atacante real hiciera esto).
2. **Resumen técnico**
   - Tabla de hallazgos: ID | Título | Severidad CVSS v4 | ATT&CK ID | Estado (confirmado/probable) | Sistema afectado.
   - Cadena(s) de ataque logradas: foothold → privesc → pivot → objetivo final (el valor real del engagement está aquí).
   - Nivel máximo de acceso alcanzado (root/DA/admin cloud).
3. **Detalle por hallazgo** (ficha repetible):
   - **Título** claro ("Ejecución remota de código vía deserialización en app X").
   - **Severidad** con vector CVSS v4 completo razonado.
   - **Descripción** y **impacto** potencial.
   - **Reproducción** paso a paso COMPLETA con los comandos exactos e inputs que funcionaron.
   - **Evidencia**: outputs reales capturados durante el engagement (nunca inventados ni editados).
   - **Contra-evidencia (Counterevidence)**: argumento más sólido en contra del hallazgo o su severidad (ver sección obligatoria abajo).
   - **Remediación** inmediata (parche/config) + recomendación estructural (proceso/diseño).
   - **Detectabilidad**: qué vería el defensor — regla de detección (Sigma/SIEM/EDR) que habría catcheado este hallazgo en el momento exacto. Un hallazgo sin detección posible es un hallazgo que volverá: la regla se entrega junto al parche.
   - **Referencias** a CVE/CWE/ATT&CK cuando aplique.
4. **Negative findings valiosos** (técnicas probadas que no resultaron): dan contexto real de cobertura y evitan falsas sensaciones de seguridad donde hubo prueba exhaustiva.
5. **Trabajo de limpieza** (crítico en engagements reales): cuentas/artefactos/persistencias creadas — todo revertido o pendiente de revertir.
6. **Cobertura declarada**: grid ATT&CK (§A) y checklist WSTG (§B) de `ops/alignment-grids.md` adjuntos al anexo, con `N-A` justificados y negative findings nombrados.
7. **Plan de re-test**: hallazgos a re-verificar, fecha propuesta, criterio de paso por hallazgo y quién valida. Un engagement real sin re-test es un engagement a medias.
8. **Anexo metodológico** para reproducibilidad.

## Escala de severidad (CVSS v4 simplificada como guía)

| Nivel | Guía |
|---|---|
| Crítica | RCE/remoto sin auth, DA obtenida, exposición masiva de datos críticos |
| Alta | Privesc local a root/SYSTEM, acceso autenticado a datos sensibles, RCE con precondiciones |
| Media | Bypass de autorización puntual, divulgación informativa sensible, contraseña crackeada de servicio interno |
| Baja | Configuraciones débiles, headers, enumeración, información publicada innecesaria |

## Contra-evidencia obligatoria por hallazgo (Counterevidence)

Cada ficha técnica incluye un bloque explícito de contra-evidencia para frenar falsos positivos y severidades infladas antes de entregar el informe:

- **Regla de no-vacío**: prohibido rellenar con `"None"`, `"N/A"` o fórmulas genéricas; siempre debe redactarse el argumento más fuerte en contra de que la vulnerabilidad sea real o merezca esa puntuación.
- **Ejes mínimos a cuestionar**: causa raíz alternativa (p. ej. comportamiento intencional o mock), alcance real del impacto medido, precondiciones necesarias (auth previa, interacción de víctima, acceso local) y explotabilidad efectiva bajo controles presentes (WAF, CSP, segmentación).
- **Banda de sensibilidad**: indicar explícitamente qué evidencia adicional o condición operativa subiría o bajaría la severidad asignada.

## Anclas de calibración de severidad (CVSS v4)

Referencia rápida para corregir sesgos frecuentes de sobre-puntuación o sub-puntuación al calcular vectores CVSS v4:

| Error típico | Dirección del ajuste | Criterio de calibración |
|---|---|---|
| RCE teórico sin PoC verificable | Bajar | Sin ejecución demostrada bajo oráculo R39 queda en hipótesis o severidad de la primitiva realmente probada |
| Ignorar impacto encadenado demostrado | Subir | Si el salto está probado extremo a extremo, puntuar el impacto del estado final alcanzado y no el paso aislado |
| Asumir que un WAF bloquea sin probar | Verificar | Ni rebajar ni dar por explotable por intuición: probar bypass/alcance real en el canal afectado y documentar resultado |
| Tratar igual XSS Self, Reflected y Stored | Diferenciar | Ajustar privilegios, interacción de usuario y alcance según persistencia y contexto de ejecución real |
| Info disclosure marcado Crítico sin cadena | Bajar | Filtraciones técnicas o metadatos sin ruta probada hacia compromiso crítico se calibran por sensibilidad directa del dato |

## Reglas de encadenamiento (Attack Chaining)

- **Continuidad probada por salto**: cada transición de la cadena debe demostrarse de forma independiente verificando que la salida exacta del paso N sirve como entrada válida del paso N+1 (`output N == input N+1`), sin suponer conexiones no ejecutadas.
- **Severidad del estado final**: la puntuación de una cadena refleja el impacto real del estado terminal alcanzado (no la suma aritmética de las severidades individuales).
- **Complejidad acumulada**: cada salto adicional, precondición temporal o requisito de interacción eleva la complejidad de ataque (`AC`/`AT`) y debe quedar reflejado en el vector CVSS v4 de la cadena.

## Formato Delta para re-evaluaciones

En re-tests o evaluaciones periódicas sobre el mismo objetivo, cada hallazgo se compara mediante la clave estable `(asset, endpoint/port, clase)` usando cuatro estados cerrados:

| Estado Delta | Criterio operativo | Evidencia requerida |
|---|---|---|
| `NEW` | Clave ausente en la corrida previa y confirmada en la actual | Ficha completa con oráculo R39 y contra-evidencia |
| `RESOLVED` | Clave presente antes que falla de forma consistente al re-probar la misma sonda y bypasses | Salida de re-test + control negativo documentando el cierre |
| `UNCHANGED` | Clave persiste con idéntica causa raíz e impacto en la corrida actual | Evidencia fresca de vigencia en sesión nueva |
| `REGRESSED` | Clave marcada `RESOLVED` en un ciclo previo que vuelve a reproducirse | Traza nueva comparada contra la referencia previa cerrada |

## Métricas del grafo antes de cerrar informe (con denominadores)

Antes de escribir el executive summary, medir la calidad del grafo del engagement:

```bash
python -B resources/scripts/metrics.py --db engagement.db --eng <ENG>
# o JSON para encadenar: --json
```

La tabla sale CON cifras crudas en cada tasa (`50.0% (2/4)`): detección (VERIFIED sobre
intentadas), falsos positivos (muertas QUE TENÍAN evidencia), resurrección (rutas muertas
2x que volvieron con verified), cooldown activo, puertas R16 abiertas y comandos por
arista verificada (coste por éxito). Denominador 0 → «—» explícito, nunca tasa inventada.
Receta completa: `resources/recipes/KB-METRICS-01.md`. Complementa a `passat1_eval.py`
(pass@1 del agente) — esta mide el GRAFO, aquella mide al AGENTE.

## Reglas finales

- Sin evidencia real en la ficha → el hallazgo se marca "probable", nunca "confirmado".
- Cada severidad justifica su vector; dos revisores deben llegar al mismo número.
- Executive summary debe ser entendible por alguien sin perfil técnico: sin acrónimos sin traducir, impactos antes que técnicas.
- El reporte es un doc → aplica skill `docs`/`pdf` según el usuario quiera entregarlo (Word/PDF).
