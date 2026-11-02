> Historical evidence-support definition. Current Reality priority uses [v6](SCORING_V6.md); confidence is retained separately.

# Scoring v5: soporte de evidencia y prioridad separada

Versión: `v5.1-reviewed-sources`, 2 de noviembre de 2026. Sustituye la escalera
v4.5 y la especificación histórica v4.1. Es una política explicable, no un
modelo calibrado de riesgo ni una predicción de prevalencia.

## Rúbrica de Reality

| Evidencia disponible | Reality |
| --- | ---: |
| Sin evidencia de explotación suficiente | 0 interno; el detalle muestra «—» |
| Repositorio candidato | 1 |
| PoC publicado en Exploit-DB | 2 |
| Verificación técnica explícita de fuente confiable | 4 |
| Explotación confirmada en KEV o por fuente configurada como confiable | 7 |
| Al menos dos orígenes de confirmación explícitamente revisados como independientes | +1, solo con explotación confirmada |
| Observación de ataque fechada en los últimos 30 días UTC | +1, solo con explotación confirmada |
| Campaña documentada por fuente confiable | +1, confirma explotación por sí misma |

Máximo 10. Los componentes de publicación/verificación no se suman a la
confirmación: se usa la base de mayor evidencia. Una campaña sola resulta en
8: confirmación 7 + campaña 1. Sin datos adicionales, dos CVE confirmados pueden
tener el mismo 7 legítimamente. La interfaz muestra el estado y motivo de
revisión; no interpreta ese empate como igual riesgo o prioridad.

EPSS, CVSS, estrellas, forks y el flag histórico de ransomware no suman puntos.
El flag de ransomware se conserva como señal explícita. La fecha de ingreso a
KEV, publicación de un artículo, creación de sighting o refresco del feed no
constituye por defecto una fecha de ataque. Tampoco un PoC prueba uso real.

Los ceros significan falta de evidencia observacional suficiente, incluso si
EPSS está disponible. La predicción puede ser alta con Reality sin evaluar:
la categoría y la cola lo reflejan. Una predicción baja conserva su significado
de predicción; no demuestra ausencia de ataques.

## Procedencia, independencia y actualidad

`evidence` conserva `trusted`, `active`, fuente, identificador, URL, fecha del
documento y contenido. Esta versión agrega `independence_key` y `activity_date`.

- Solo cuentan observaciones activas y confiables de tipo `exploited`,
  `exploit-verified` o `campaign`, según el componente.
- `independence_key` identifica el origen original de la evidencia, revisado
  explícitamente; las republicaciones comparten clave. Distintos dominios,
  autores o URLs no se consideran automáticamente independientes. KEV confirma
  explotación, pero su origen de telemetría subyacente no está declarado: no
  cuenta automáticamente como un origen independiente de otros reportes.
- `activity_date` es una fecha DATE de ataque documentado, distinta de
  `event_date` (fecha del documento/reporte). No se extrae automáticamente del
  timestamp de creación de un sighting ni de texto generado por un LLM.
- Fechas futuras y observaciones no confiables no activan recencia. Al vencer
  30 días, se pierde solo el punto de actualidad; la confirmación histórica
  permanece. La fecha límite participa en el fingerprint evaluado en SQL.
- Un digest de procedencia entra en el fingerprint: cambios en fuente, URL,
  identificador, claves o fechas quedan registrados aunque no cambie el score.

Los alimentadores actuales no fabrican las nuevas observaciones a partir de
campos que no las sustentan. Por eso los casos reales disponibles pueden no
ocupar todos los niveles. `scripts/review_evidence.py` permite incorporar
reportes revisados, con URL y nota, mediante ejecución del operador; por defecto
solo muestra el registro propuesto. `--apply` persiste y recalcula el CVE.
No agrega autenticación de usuarios, CMDB ni inventario de productos.

El backfill automático incorpora otro namespace, `primary-report-backfill`,
mediante afirmaciones primarias acotadas y con cita literal. No asigna
independencia automáticamente. El detalle distingue ese método de la revisión
del bundle. Sus candidatos ambiguos no cambian scores, y una retractación
explícita pone en cuarentena únicamente sus afirmaciones automáticas. Ver
[ventanas, reintentos y límites](EVIDENCE_BACKFILL.md).

### Corrección v5.1: conectar datos reales

La primera entrega v5 desplegó la rúbrica pero dejó vacías las cuatro dimensiones
nuevas. Sus pruebas de cálculo no detectaron la falta de alimentación: los
1.809 casos confirmados de producción siguieron en 7. La corrección incorpora
`agents/reviewed_reports.py` antes de cada scoring del worker y agrega una
verificación de cobertura, propagación a scores y versión de los casos reales.

`config/reviewed_reports.json` conserva seis reportes primarios revisados,
captura SHA-256, fragmento de respaldo, fecha de revisión y afirmaciones con su
alcance. Los bytes consultados se guardan localmente en
`data/evidence-report-cache/<sha256>.html`. El bundle contiene hechos, no scores
ni excepciones numéricas por CVE. El cargador es offline e idempotente; importar
una nueva edición requiere revisar los documentos. No descubre o reinterpreta
automáticamente cualquier artículo nuevo ni pretende cobertura completa.

La cobertura inicial es de cinco CVE:

- PHP2Shell: Unit 42 verifica una campaña contra interfaces PAN-OS expuestas.
  La actualización del 29 de octubre declara explotación en curso: la fecha es
  una observación «a esa fecha», no el inicio del ataque. Dream y Unit 42
  describen/verifican los mismos artefactos: comparten una clave de origen y
  no generan un punto por independencia entre esos dos reportes.
- Linux TCP RCE: el boletín AWS describe una demostración técnica con MPTCP.
  Se incorpora como verificación de exploit, sin fecha de ataque ni campaña.
- Log4Shell: Microsoft aporta su propia telemetría de campaña; VMware aporta
  mediciones NSX distintas. Los dos orígenes tienen revisión explícita de
  independencia. Sus documentos históricos no se vuelven actividad reciente.
- MOVEit: Mandiant documenta su investigación directa de campaña y la fecha
  observada del 27 de mayo de 2023. No establece actividad actual.

Los casos restantes pueden seguir empatados en 7. La portada declara cuántos
reportes adicionales y CVE tienen revisión: ausencia de revisión no significa
ausencia de campaña. El detalle muestra los enlaces, alcance y base de fecha
usados por el score, congelados en su snapshot. Retirar un hecho del bundle
inactiva solo su observación administrada, sin borrar evidencia de otras fuentes.

`scripts/verify_reviewed_scoring.py` impide aceptar una carga sin fechas, orígenes,
campañas y verificación técnica, o con casos del bundle sin score actualizado.
Estas son comprobaciones de la cobertura inicial, no parámetros para forzar
dispersión artificial en el catálogo completo.

`validated_poc_count` se conserva por compatibilidad; estrellas/forks dejaron
de escribir validación. El scoring y dashboard derivan la corroboración de
observaciones `exploit-verified` confiables, ignorando valores históricos del
contador. No se afirma haber ejecutado exploits en este proyecto.

## Categorías y lenguaje público

Los códigos internos históricos se conservan para filtros, URLs y reglas de
alerta. Sus etiquetas públicas evitan juicios sobre la proporcionalidad de la
prensa:

| Condición | Código | Interpretación pública |
| --- | --- | --- |
| Explotación confirmada, Hype ≥ 6 | Earned the hype | Atención con explotación observada |
| Explotación confirmada, Hype < 6 | Sleeper | Explotación con menor cobertura reciente |
| PoC publicado/verificado sin confirmación, o EPSS fresco ≥ 0,70 | Watch | PoC/predicción: ataques sin confirmar |
| Sin las anteriores y EPSS ausente/caducado | Unknown | Datos insuficientes |
| Hype ≥ 7 con EPSS disponible, sin las anteriores | Overhyped | Atención con evidencia limitada |
| Resto | Quiet | Atención limitada; revisar evidencia |

Un PoC nunca habilita por sí solo `Sleeper` o `Earned the hype`. Un índice de
atención alto con evidencia limitada no prueba que la prensa se haya equivocado.
Ransomware y EPSS se presentan por separado, con su alcance.

## Prioridad operativa

La cola es lexicográfica, sin un nuevo promedio ponderado:

1. Explotación confirmada con ataque reciente explícitamente fechado.
2. Explotación confirmada histórica; actividad actual no establecida.
3. Exploit técnicamente corroborado, ataques sin confirmar.
4. Predicción EPSS fresca ≥ 0,70, ataques sin confirmar.
5. PoC publicado, ataques sin confirmar.

Dentro de cada banda se usa fecha de actividad, EPSS fresco, fecha de admisión
a KEV e identificador estable. EPSS caducado no desempata. Esta es una prioridad
de revisión pública; no incorpora exposición o criticidad de una organización.
Los controles de publicación y paginación operativa siguen independientes.

## Atención y persistencia

Hype conserva `0.60*Media + 0.25*Tone + 1.5*branding_flag`; Media usa historias
distintas de prensa de los últimos 30 días, normalizadas a 0–10. Advisories,
catálogos y CVSS no agregan atención. EPSS vence tras siete días.

Cada evaluación guarda señales, desglose de la rúbrica, estado y motivo de
prioridad en `score_evaluations.input_snapshot`. El detalle usa ese snapshot;
`score_history` registra cambios de número/categoría. Un cambio de algoritmo
puede mover curvas sin que haya ataques nuevos: no comparar versiones como
si fueran una serie observacional homogénea.

## Validación y límites

- Seis casos positivos se extrajeron del catálogo oficial CISA, conservando
  URL, versión y SHA-256 en `config/scoring_v5_cases.json`. Verifican pertenencia
  al catálogo, sin inferir fechas de ataque o ausencia global de explotación.
- Los casos editoriales PHP2Shell/Linux del repositorio se muestran como
  contexto fechado; no se convierten automáticamente en entradas confiables
  del algoritmo ni se usan como verdad negativa de ataques.
- Pruebas de contrato verifican popularidad, corroboración, independencia,
  duplicados, fechas futuras/caducadas, retiro de observaciones, categorías,
  prioridad, fingerprints y replay de snapshots.
- `scripts/compare_scoring_v5.py` ejecuta una comparación de solo lectura en
  snapshot consistente, con cursor de servidor y memoria por lotes. Reproduce
  v4.5 sobre las mismas entradas y compara con v5. No envía alertas ni modifica
  scores. Ver `docs/scoring-audit/2026-11-02-v5-comparison.json`.
- El laboratorio comparó 398.734 registros: 24.485 clasificaciones PoC-only
  pasaron de Sleeper a Watch; cero violaciones de confirmación/categoría.
- La comparación de solo lectura en personal1 evaluó 399.015 registros. Corrige
  24.604 categorías basadas solo en PoC: 24.594 pasan a Watch, nueve a Quiet y
  una a atención con evidencia limitada. Las últimas diez dependían de una
  supuesta validación por popularidad de GitHub. Ver
  `docs/scoring-audit/2026-11-02-v5-production-shadow.json`.
- Primera entrega v5: 286 pruebas aprobadas. Auditoría semántica independiente: cero
  violaciones (`2026-11-02-v5-semantic-audit.json`). El laboratorio recalculó
  398.734 CVE en 134,94 segundos y la segunda pasada recalculó cero. Producción
  recalculó 399.015 CVE en 207,76 segundos, también con segunda pasada de cero.
- La primera entrega v5 se desplegó en personal1 mediante A/B, slot `b`. La verificación posterior
  encontró todos los scores en v5 y cero categorías de explotación observada
  para estados sin confirmación. Portada, detalle y health respondieron 200.
  Ver `2026-11-02-v5-production-verification.json` para hashes y respaldo.
- Corrección v5.1: 298 pruebas aprobadas y auditoría semántica sin violaciones.
  El laboratorio validó ocho observaciones de seis reportes en cinco CVE,
  incluyendo las cuatro dimensiones que estaban vacías. La pasada siguiente
  recalculó cero. Producción recalculó 399.028 CVE y pasó el gate de cobertura
  y propagación (`2026-11-02-v51-production-verification.json`).
  Se promovió el slot `a` y se reinició el worker con la misma imagen.
  Las cuatro fichas públicas verificadas muestran PHP2Shell 9, kernel TCP RCE 4,
  Log4Shell 9 y MOVEit 8, con sus reportes y alcance visibles. Son resultados de
  soporte de evidencia, no porcentajes de víctimas o prevalencia global.

Estos resultados validan implementación y coherencia de la política, no una
mejora predictiva frente a EPSS. Los pesos 1/2/4/7 y los tres incrementos son
decisiones de producto explícitas, no parámetros ajustados estadísticamente.
No se cuantifican víctimas ni prevalencia global a partir de estas fuentes.

Referencias: [CISA SSVC, estados de explotación](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf),
[FIRST EPSS FAQ](https://www.first.org/epss/faq),
[snapshot oficial KEV](https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities.json).
