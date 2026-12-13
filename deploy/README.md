# VulnRadar deployment

Production uses `deploy/docker-compose.server.yml`: Cloudflare Tunnel forwards
to Caddy on `127.0.0.1:8501`, which routes to the active dashboard slot.
Dashboard A and B are available for inspection on loopback ports 8511 and 8512.
The worker runs sync -> enrich -> intel -> score -> alert independently of slots.
This runbook describes repository configuration, not a live health report.

## Configuration

- Code directory: `/opt/vulnradar`; persistent mirror: `/opt/vulnradar/data`.
- Secrets: `/opt/vulnradar/deploy/.env.prod`, permissions `600`.
- External PostgreSQL: `DATABASE_URL`; external Docker networks: `db` and
  `internal` (LiteLLM), plus the Compose default network for outbound traffic.
- LiteLLM endpoint: `http://litellm:4000/v1`; select model/key through the env file.
- `SEED_DEMO=0` in both production slots.
- `/soc`, `/agentes` and `/agents` require `SOC_USER`/`SOC_PASSWORD`. Without a
  password, access stays closed. `/` and `/cve` remain public.
- Production sets `SOC_COOKIE_SECURE=1`: access SOC over HTTPS through the
  tunnel. A Secure cookie is not sent over a direct HTTP inspection URL.

## Deploy

```bash
bash deploy/deploy.sh
```

The script performs preflight checks, transfers the source, bootstraps server
configuration, builds the inactive slot, checks health and switches Caddy traffic.
The worker is recreated against the new image before the dashboard promotion.
Use `--from-worktree` for uncommitted changes, `--allow-dirty` to deploy committed
HEAD from a dirty checkout, `--no-build` to skip the explicit production image
build, and `--skip-cloudflare` to omit tunnel/DNS reconciliation. The A/B helper
still builds its candidate during promotion. The mirror and env file are
persistent server data and must not be overwritten by source transfer.

`deploy/deploy.sh` reads its connection settings from the environment or from an
untracked, gitignored `deploy/deploy.env`:

- `DEPLOY_HOST` — `user@host` of the server (required).
- `PUBLIC_URL` — public https URL used by the final checks (optional; skipped
  when empty).
- `CLOUDFLARED_BIN` — path to `cloudflared` (default: `cloudflared` on PATH).
- `DEPLOY_SSH_KEY` — SSH identity (default: `~/.ssh/id_ed25519`).

Analytics (Umami-compatible) is opt-in: set `ANALYTICS_HOST` and
`ANALYTICS_WEBSITE_ID` in `deploy/.env.prod` on the server. Without them no
snippet is injected. If the server shares a LiteLLM virtual key with another
app, run the bootstrap with `LLM_KEY_SOURCE_ENV=/path/to/that-app.env` to copy
it into `.env.prod` (it is never printed).

Local A/B commands use `scripts/ab.sh`; `deploy/deploy.sh` supplies production
paths and configuration. Local proxy is port 8500; production proxy is 8501.

## Upgrade behavior

V6 changes Reality's definition from evidence support to general threat priority.
Keep a fresh DB/source/image backup and pause **worker and evidence-backfill**.
Run `scripts/migrate_priority.py --publish --report /app/data/v6-migration.json`
with the candidate image: it stages private temp outputs, validates them and
publishes scores/evaluations/history atomically. Promote the dashboard and
recreate both writers from the v6 image before resuming. The primary-assertion
cursor is preserved. Rollback requires stopping both writers before changing
the scoring image; never let the old backfill overwrite the new definition.
The UI labels legacy records as pending rather than treating old support scores
as priority, and plots only the current metric version. See `docs/SCORING_V6.md`.

Scoring v5 adds `evidence.independence_key` and `activity_date` through additive
DDL. Keep a database/source backup and compare the candidate with
`scripts/compare_scoring_v5.py` before promotion. Pause the old worker while
recalculating; restart it from the same image as the promoted dashboard.
The rollout changes PoC-only categories to Watch (or removes GitHub popularity
as supposed verification). Review configured alert channels before replaying
historical data; a category migration is not a newly observed attack.
`docs/SCORING_V5.md` describes the rubric and conservative provenance rules.
For v5.1, run `python agents/scoring_agent.py` so the reviewed-report feeder runs
before recalculation. Then require `scripts/verify_reviewed_scoring.py --report
/app/data/reviewed-source-coverage.json` to exit zero. A working formula and HTTP
200 alone do not establish that the new evidence dimensions are populated.

`python -m core.db` (and the worker, once, at process start) applies additive
schema changes. Dashboards and `evidence-backfill` do not run DDL: replaying
`ALTER TABLE ... ADD COLUMN IF NOT EXISTS` takes `AccessExclusiveLock` even
when the column exists and deadlocks with dashboard reads. Migration holds a
Postgres advisory lock, sets `lock_timeout`, retries lock errors, commits each
statement, and skips `ADD COLUMN` / `CREATE INDEX` / `CREATE TABLE` when the
object already exists. `deploy/deploy.sh` runs that migration after the image
build and before recreating the worker. It also writes `deploy/VERSION` on the
server (commit SHA, UTC time, whether the image was rebuilt). `pg_trgm` is
installed in `public` for shared index visibility. The database role must be
allowed to apply these changes; inspect startup logs and verify schema
readiness before promoting a slot.

Alert delivery: the first time a channel is enabled, current matches are
recorded in `alerts_sent` and not posted (`--baseline` does this on demand).
Each later run posts at most `ALERT_MAX_PER_RUN` (default 25) and sends one
summary for the overflow. `ALERT_WATCH_ENABLED=0` turns off the `watch` rule
without changing thresholds. No webhook is configured by this repository.

- Existing scores are recalculated once to populate versioned fingerprints.
  Subsequent passes only recalculate changed inputs in batches of 2,000.
- Category correction: Reality >= 6 and Hype < 6 is `Sleeper`, including the
  previous gap at Hype 5-6. Category-only changes enter `score_history`.
- Old HMAC SOC cookies require a new login. New sessions expire after 24 hours
  on the server, are shared across slots and are revoked at logout. Password or
  username changes invalidate existing sessions.
- Old PoC records are eligible for a fresh check. Successful checks (including
  empty results) refresh after 24 hours. Failures preserve evidence and retry
  after 15 minutes.
- New and modified CVEs populate vendor/product during ingestion. Populate
  missing products in historical records once with:

  ```bash
  python scripts/backfill_products.py
  ```

- Missing sync watermark triggers a full import, including after an interrupted
  initial load. If an older version already adopted a watermark over an
  incomplete catalog, explicitly repair it once:

  ```bash
  python agents/sync_agent.py --full
  ```

  Run these commands inside the worker container or a configured environment
  against the intended production database. They update data. Stop the regular
  worker during a full repair to avoid simultaneous mirror updates.

## First boot and health

The first cycle clones CVE List V5 and imports the full catalog before enriching
and scoring. It can take longer than `SYNC_INTERVAL_MINUTES`; that setting is
the sleep after each cycle, not a hard scheduling deadline.

```bash
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod ps
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod logs --tail 50 worker
curl -f http://localhost:8501/health
curl -f https://vulnradar.munalabs.eu/
```

`/health` checks that the HTTP server is responding. It does not verify database
connectivity, schema completeness, freshness or worker progress. Inspect
`agent_events` or the authenticated SOC panel for pipeline health.

## Operations and tests

The `evidence-backfill` service runs the resumable 30-day primary-report scan
independently of the regular worker. It has no inbound port, a read-only image,
a dedicated cache bind mount, and only the DB credential (no LLM/SOC secrets).
`deploy/deploy.sh` force-recreates it together with the worker so a deploy does
not leave the previous image running. On start it reclassifies
`no_primary_reference` rows to `no_source`. It does not apply schema. After
deploying code and additive schema, recreate **both** writers so the same
scoring mutex protocol is used. Inspect cohort progress and review gaps with:

```bash
docker compose -f deploy/docker-compose.server.yml --env-file deploy/.env.prod exec -T --interactive=false evidence-backfill python scripts/run_evidence_backfill.py --status
```

The service survives restarts and does not reset its cursor on deploy. Stop it
with Compose to pause without dropping its tables/cache. Detailed limits and
interpretation are in `docs/EVIDENCE_BACKFILL.md`.

Use `deploy/backup-db.sh` for PostgreSQL backups and check its configured backup
directory and retention before scheduling it. Use a dedicated PostgreSQL test
database. Test schemas have a per-invocation namespace and cleanup only targets
explicitly registered schemas.

The image excludes `.env*` and `deploy/` through `.dockerignore`; production
secrets are injected through the env file. Public dashboard errors return a
generic response, while exception details remain in server logs. Containers
currently run as root inside the image. Deployment readiness should include
schema logs and worker progress as well as HTTP health.

## Scoring v4.1 upgrade

Apply `schema.sql` through `init_db()` before running new workers: this adds
source observations, source health, separate PoC counters, EPSS metadata,
attention refresh deadlines and `score_evaluations`. Schema errors now prevent
startup. Numeric constraints apply to new/changed rows; legacy constraints are
installed `NOT VALID` so old bad data must be audited/recomputed before validation.

The scoring version bump invalidates old fingerprints. Refresh real sources and
recalculate scores before judging changed categories; old aggregate counters and
untyped mentions do not establish source provenance. Missing/stale EPSS becomes
Unknown, curated public PoC/high EPSS becomes Watch, and confirmed exploitation
has a Reality floor of 7. Add `CIRCL_TRUSTED_AUTHORS` only after reviewing reporter
identities. An empty allowlist preserves reports without asserting confirmation.

Reality is an ordinal index; the new tier thresholds and attention weights are
explicit safety/product rules, not fitted probabilities. The real-data lab and
three-cohort KEV proxy backtest are documented under `docs/SCORING_LAB.md`.
Production has not been deployed by the lab scripts.
