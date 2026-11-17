# Backfill de evidencia por ventanas de 30 días

El proceso recorre **CVE por fecha de publicación**, no meses de noticias ni
fechas de ataque. Enriquece el estado actual con reportes conocidos al consultar:
no reconstruye un score histórico ni es un backtest predictivo.

## Calendario y persistencia

La primera ejecución fija un ancla UTC y toma 30 días de calendario, incluyendo
el día actual. El 2 de noviembre de 2026 corresponde a `[2026-10-04, 2026-11-03)`:
4 de octubre–2 de noviembre inclusive. La siguiente ventana es
`[2026-09-04, 2026-10-04)`. No se desplazan las ventanas al reiniciar ni hay
solapamientos. La última se recorta a la primera publicación válida del catálogo.

Se espera a `cvelist_head` (o al marcador del laboratorio) para no dar por vacíos
meses todavía no importados. `--allow-partial-catalog` permite operar con una
importación parcial explícita. Registros sin fecha o no PUBLISHED no se
consideran una cobertura implícita del barrido.

Las tareas tienen prioridad inicial para KEV, observaciones de explotación,
atención alta y candidatos de PoC. Una clave única por CVE y versión de extractor
evita repetirlo en otras ventanas. La ventana activa incorpora CVE que lleguen
tarde mientras sigue abierta. Las finalizadas reflejan el catálogo conocido
al procesarlas; nuevas referencias de un CVE ya recorrido no se rastrean
continuamente con este pase histórico.

Una cola `live` separada atiende publicaciones nuevas posteriores al ancla,
reservando hasta un cuarto de los pasos de cada lote. Los feeds normales
continúan por su cuenta, independientemente de este proceso.

## Límites y continuidad

El servicio ejecuta lotes de hasta 20 pasos, con hasta tres documentos por paso.
Un CVE con más referencias continúa desde su cursor de documento. Después del
lote espera 60 segundos; no significa que un lote completo termine cada minuto.

Límites por lote: 80 solicitudes, presupuesto de 180 segundos de red/trabajo
(una espera de DB puede extenderlo), doce segundos por solicitud y separación
de 2,5 segundos entre solicitudes. Caché de siete días, HTML/texto de hasta
2 MiB, texto extraído de hasta 200.000 caracteres y límites estructurales de
HTML. PDF y páginas que necesitan JavaScript quedan como brechas de cobertura.

Los bytes originales se comprimen en `data/evidence-backfill/<sha256>.html.gz`;
el SHA identifica los bytes descomprimidos. La caché tiene presupuesto de 2 GiB
y exige 1 GiB libre antes de escribir. No se borran otros datos para hacer lugar.
Un límite de recursos deja trabajo pendiente y aparece en `budget_stop`, sin
agotar reintentos.

Las tareas usan leases de cinco minutos y checkpoints por documento. Un reinicio
recupera leases vencidas. Los bloqueos PostgreSQL, separados por esquema, impiden
dos backfills simultáneos. Un mutex adicional serializa el scoring normal con
la escritura/recálculo del backfill, evitando sobrescrituras con entradas viejas.

## Descubrimiento y calidad

Se reúnen referencias CNA/ADP, menciones y evidencia almacenadas. Se consultan
hasta diez resultados del índice público de Hacker News por CVE como
descubrimiento complementario. Un resultado/título de búsqueda nunca confirma
explotación. Una caída del índice no cancela las referencias primarias conocidas.

Solo se descargan los prefijos de publicaciones primarias declarados en
`config/primary_backfill_sources.json`; cada redirect se valida. No se envían
credenciales a los sitios ni se depende de LLM o suscripción de Grok.

`primary-assertions-v1` reconoce un subconjunto conservador de afirmaciones en
inglés. Exige CVE explícito y unívoco en el pasaje, autoría observacional y
afirmación concreta sin calificadores que invaliden la inferencia. No es un
análisis semántico perfecto ni sustituye una revisión técnica independiente.

- Laboratorio/demostración puede producir verificación técnica, no uso real.
- Intentos, escaneo, hipótesis, atribuciones secundarias y varios CVE en un
  pasaje quedan como candidatos no confiables para revisión.
- Ejercicios simulados y retractaciones bloquean la confirmación automática.
  Una retractación explícita pone en cuarentena solo las observaciones
  automáticas de ese CVE/URL; conserva otras fuentes y la historia. Un fallo de
  red o cambio de markup no borra evidencia histórica.
- Una fecha de ataque necesita una cláusula literal de observación con fecha.
  Publicación, actualización, parche y refresco de caché no habilitan recencia.
  Fechas futuras no se aceptan.
- No se asignan claves de independencia automáticamente. Dos notas o dominios
  no crean un punto extra por sí mismos.

Los hechos aceptados usan `primary-report-backfill`; candidatos usan
`trusted=false` y no alteran el score. Se conservan cita completa, método, URL,
bytes/hash y base de fecha. La ficha pública muestra un extracto breve y declara
extracción automática sin revisión independiente. Se prefieren observaciones
revisadas ante duplicados de URL.

Cada documento aceptado recalcula solo su CVE con la misma rúbrica v5.1. No hay
excepciones numéricas por identificador. Confirmar de nuevo un hecho conocido
puede conservar el score anterior.

## Estados y cobertura

Tareas: `pending`, `running`, `retry`, `done`, `no_source`, `needs_review`.
`no_source` es terminal: el CVE no tenía ninguna referencia en la lista de
editoriales y la búsqueda en HN no devolvió un URL permitido. No hay nada que
revisar y el siguiente lote no la vuelve a tomar. Candidatos, documentos
inaccesibles y cualquier otro error siguen en `needs_review`.

Las URLs se normalizan antes de deduplicar (se quita la barra final, salvo la
raíz). La misma nota de Mandiant con y sin `/` no se cuenta dos veces.

Errores de búsqueda y documentos tienen reintentos acotados; 403/429/503 activan
cooldown persistente por host. Se conservan códigos de error sanitizados.

Filas antiguas en `needs_review` con error `no_primary_reference` se reclasifican
una vez al arrancar el servicio, o a mano:

```bash
python scripts/run_evidence_backfill.py --reclassify-no-source
```

Cuando no quedan tareas pendientes/en ejecución/reintento, la ventana termina
`complete` si no se detectaron brechas pendientes, o `partial` si hay documentos
ambiguos, referencias no soportadas, fuentes inaccesibles o revisiones necesarias.
`no_source` no deja la ventana en `partial`.
Ambos estados permiten pasar a la ventana anterior; los candidatos siguen
almacenados. Una tarea puede tener un hecho aceptado y otros pasajes pendientes.

**Procesado no significa ausencia de ataques ni revisión de toda Internet.** La
cobertura se limita a referencias conocidas, editoriales permitidas y búsqueda
muestreada. La portada muestra avance global, separado de sus filtros; la
lectura se actualiza al cargar la página.

## Operación

En personal1:

```bash
cd /opt/vulnradar
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod up -d evidence-backfill
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod logs --tail 5 evidence-backfill
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod exec -T --interactive=false evidence-backfill python scripts/run_evidence_backfill.py --status
```

En el laboratorio:

```bash
docker compose -f docker-compose.lab.yml run --rm runner python scripts/run_evidence_backfill.py --batch-size 3
docker compose -f docker-compose.lab.yml run --rm runner python scripts/run_evidence_backfill.py --status
```

`--no-discovery` inspecciona solo enlaces conocidos; `--loop` mantiene el proceso;
`--batch-size` acepta 1–100 pasos y `--interval` al menos diez segundos. Detener
el contenedor pausa el trabajo conservando el cursor.

Persistencia: `primary_backfill_windows`, `primary_backfill_tasks`,
`primary_backfill_documents`, `sync_state`, `source_runs`. Una nueva versión de
extractor obtiene su propio cursor; un deploy rutinario no lo reinicia.
`source_runs` registra PARTIAL cuando quedan revisiones o reintentos.
