# Reality v6: prioridad de amenaza y confianza separada

Implementación: `v6-threat-priority`. Esta definición fue elegida para que la
cifra discrimine prioridad general usando actividad, severidad y predicción.
La escala v5 medía soporte de evidencia; sus números no son comparables con v6.
Los reportes, su alcance y la confianza de explotación se conservan aparte.

## Fórmula de producto

Sea `V = CVSS/10` (severidad técnica) y `E = EPSS` fresco (0–1). Sea `C` una
campaña documentada por una fuente confiable y `A` una observación explícitamente
fechada de ataque en los últimos 30 días; ambos son indicadores 0/1.

```text
Explotación confirmada:
  Reality = 7 + 1.5*V + 0.5*E + 0.4*C + 0.6*A          [7,10]

Sin explotación confirmada:
  Reality = 3.5*V + 2.5*E + artefacto                 [0,6.9]
  artefacto = 0.9 si existe verificación técnica confiable
              0.4 si existe PoC publicado sin verificación
              0   en otro caso
```

Se usa una cifra decimal, con redondeo half-up. No se acumulan los dos bonos de
artefacto. La confirmación observacional conserva un piso de prioridad por
encima de la predicción sin confirmar. Dentro de ese estado, la severidad pesa
más que el pronóstico. Una observación reciente puede superar una diferencia de
EPSS cuando la severidad es equivalente. Son decisiones explícitas de política,
no coeficientes ajustados a un conjunto de víctimas o pérdidas.

CVSS es severidad, no una magnitud monetaria de daño; EPSS es una probabilidad
de explotación en los próximos 30 días. Su combinación aquí es un **índice de
prioridad de revisión**, no una probabilidad calibrada, pérdida esperada,
prevalencia, cantidad de víctimas o riesgo de un activo particular. No requiere
inventario, CMDB ni cuentas de usuarios finales.

## Ejemplo que motivó el cambio

Para CVE-2026-111497, con confirmación KEV, CVSS 9,2 y EPSS 0,82641:

```text
7 + 1.5*(9.2/10) + 0.5*0.82641 = 8.793205 → 8.8
```

La confianza sigue siendo «explotación registrada»; citar nuevamente la misma
entrada KEV no crea otra confirmación independiente. El 8,8 refleja prioridad
técnica y predictiva sobre esa confirmación, no más víctimas. Hype no interviene.

## Ausencia de datos y rangos

Un CVSS ausente se distingue de un CVSS explícito de cero. EPSS inválido,
futuro o con más de siete días sigue ausente. Para cada componente numérico
faltante se muestra el intervalo que produciría su rango válido, manteniendo
fijos los hechos observados:

- Confirmado con CVSS y EPSS ausentes: `7.0–9.0`, no una nota precisa de 7.
- CVSS explícito 0 y EPSS explícito 0: `7.0` si hay explotación confirmada.
- Sin componentes de prioridad utilizables: se muestra «—».

En almacenamiento y ordenación se usa el límite inferior. El rango expresa
incertidumbre por CVSS/EPSS faltantes **dentro del estado de evidencia actual**;
no es un intervalo estadístico ni limita la amenaza real. Los puntos del gráfico
con datos faltantes representan ese límite inferior; la ficha muestra el rango.

No se renormalizan pesos cuando falta un dato: faltantes no se convierten en
riesgo bajo ni reciben puntos positivos supuestos. Nuevas observaciones pueden
cambiar el estado de evidencia y, por tanto, la banda de prioridad.

## Confianza y categorías

La evaluación de soporte v5 permanece en el snapshot `assessment`: candidato,
PoC publicado, exploit corroborado, explotación registrada o campaña documentada.
La interfaz la muestra como **confianza en la evidencia**, separada de Reality.
El antiguo número de soporte se mantiene solo como dato de auditoría.

Las claves internas de categoría permanecen compatibles y dependen de los
hechos, no de confundir prioridad alta con explotación confirmada:

- `Sleeper` / `Earned the hype`: exigen explotación registrada/campaña.
- `Watch`: PoC publicado/corroborado o EPSS fresco ≥ 0,70 sin confirmación.
- `Unknown`: información predictiva insuficiente, sin las anteriores.
- `Overhyped`: etiqueta pública «atención con evidencia limitada».
- `Quiet`: atención limitada; revisar evidencia.

Un índice alto no justifica todas las afirmaciones periodísticas ni demuestra
que todos los despliegues estén expuestos. Scope y condiciones de los reportes
siguen visibles. Las categorías no son una evaluación del riesgo de una empresa.

## Señales que no suman

Hype, branding, tono, popularidad de GitHub y cantidad de candidatos no aumentan
Reality. La corroboración independiente mejora la confianza y no vota puntos
adicionales de amenaza. El flag histórico de ransomware se muestra como señal;
no da un bono automático. Una campaña necesita evidencia confiable específica.
La fecha de ingreso a KEV, la de publicación de una noticia y la de refresco
no son una observación reciente de ataque.

## Interfaz e historia

La cola se ordena por Reality de mayor a menor; los desempates usan fecha de
actividad, EPSS fresco, admisión KEV e identificador estable. Muestra el valor o
rango, el estado de confianza y las señales. La ficha incluye «Why this
priority?» con las contribuciones exactas.

Cada evaluación guarda `signals`, `assessment` (confianza), `priority`
(componentes, faltantes, rango, cobertura numérica, política) y reportes usados.
Una nueva versión genera un punto base histórico aunque el número coincida.
La gráfica de la ficha filtra la versión actual: no une confianza v5 con
prioridad v6 como una supuesta subida de ataques. Los datos viejos no se borran.
El timeline puede variar por pronóstico o reevaluación técnica; no es una
serie de víctimas ni de frecuencia de explotación.

## Validación y publicación

Pruebas específicas cubren el Brotli informado, diferencias por severidad y
predicción con igual confirmación, confianza independiente, rangos de datos
faltantes, piso confirmado y máximo no confirmado, no inflación por Hype,
entradas no finitas y separación de métricas históricas.

```bash
python scripts/compare_scoring_v5.py --baseline evidence-support --report comparison-v6.json
python scripts/migrate_priority.py --report candidate-v6.json
```

La comparación de solo lectura usa las mismas entradas y explica que son dos
definiciones distintas; no afirma ganancia predictiva. En el laboratorio de
398.734 CVE produjo 20 niveles entre 7,3 y 9,9 para los confirmados, sin cambiar
sus estados/categorías de explotación. Ver
`docs/scoring-audit/2026-11-02-v6-comparison.json`.

`migrate_priority.py` prepara scores/evaluaciones/historia en tablas temporales.
Con los dos workers detenidos, `--publish` publica todo en una transacción,
preservando evaluaciones anteriores y sin mezclar escalas por lotes. La prueba
de publicación verifica visibilidad desde una segunda conexión e idempotencia.
Al promover el dashboard, los dos workers deben usar el scorer v6. El cursor
del backfill `primary-assertions-v1` permanece intacto.

Fuentes conceptuales: [FIRST EPSS FAQ](https://www.first.org/epss/faq),
[FIRST CVSS](https://www.first.org/cvss/). La combinación y sus pesos son una
política propia de VulnRadar, no una fórmula recomendada por FIRST.


## Verificación de despliegue (2026-11-02)

La suite final aprobó 352 pruebas. La auditoría semántica independiente no
registró violaciones. En el laboratorio se prepararon 398.734 scores sin
entradas existentes incompatibles ni valores inválidos, y se publicaron en una
transacción. El detalle se revisó visualmente con prioridad y confianza separadas.

Producción publicó 399.044 scores v6, sin versiones anteriores entre los
actuales. Hay 23 valores distintos de prioridad en los casos confirmados.
La ficha informada por el usuario (CVE-2026-111497) devolvió 8,8; PHP2Shell 9,9;
el kernel TCP RCE 4,3; Log4Shell y MOVEit 9,4. Los valores corresponden a las
entradas observadas en esa verificación, no a una promesa de que permanezcan
constantes al actualizar datos.

Dashboard, worker y backfill comparten la misma imagen; los hashes del scorer
y normalizador coinciden con el repo. Se conservó el cursor primary-assertions-v1
al reanudar ambos workers. Ver `2026-11-02-v6-production.json` para detalle,
fuentes, casos públicos, distribución y respaldo. El respaldo previo quedó en
`/opt/vulnradar/data/backups/pre-v6-20261102.sql.gz` (331.629.096 bytes), junto con
la imagen `vulnradar:pre-v6-20261102` y copia del código.
