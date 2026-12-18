"""
PostgreSQL: connection, schema and test isolation.

Production uses DATABASE_URL (external postgres). Tests reuse the same URL
with a `t_<hash>` schema per key (it used to be a SQLite file).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

import psycopg
from psycopg import sql

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schema.sql"

try:
    from dotenv import load_dotenv

    load_dotenv(REPO_ROOT / ".env")
except ImportError:  # pragma: no cover
    pass


def resolve_path(value: str, default: str) -> Path:
    """Resolves a config path relative to the repo root."""
    raw = (value or "").strip() or default
    path = Path(raw).expanduser()
    return path if path.is_absolute() else (REPO_ROOT / path)


# Tests: monkeypatch DB_PATH to a unique Path to isolate the schema.
# Production: None → public schema.
DB_PATH = None
_TEST_SCHEMAS: set[str] = set()

_NAMED = re.compile(r"(?<!:):([a-zA-Z_][a-zA-Z0-9_]*)")
_INSERT_OR_IGNORE = re.compile(r"INSERT\s+OR\s+IGNORE\s+INTO", re.IGNORECASE)


def database_url() -> str:
    url = (os.getenv("DATABASE_URL") or "").strip()
    if not url:
        raise RuntimeError(
            "DATABASE_URL es obligatorio (PostgreSQL externo). "
            "Ejemplo: postgresql://user:pass@host:5432/humo"
        )
    return url


def schema_name(path) -> str:
    """Isolation schema. None → public. Any other key → t_<sha1>."""
    if path is None:
        return "public"
    key = os.getenv("VULNRADAR_TEST_RUN_ID", "") + ":" + str(path)
    digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    return f"t_{digest}"


class Row:
    """Row with access by name and index, like sqlite3.Row.

    `SELECT AVG(a), AVG(b)` in Postgres names both columns `avg`; the
    index 0/1 still tells them apart.
    """

    __slots__ = ("_names", "_values", "_map")

    def __init__(self, pairs):
        pairs = list(pairs)
        self._names = [name for name, _ in pairs]
        self._values = [value for _, value in pairs]
        self._map = dict(pairs)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return self._map[key]

    def get(self, key, default=None):
        if isinstance(key, int):
            if 0 <= key < len(self._values):
                return self._values[key]
            return default
        return self._map.get(key, default)

    def __iter__(self):
        return iter(self._values)

    def keys(self):
        return self._names

    def values(self):
        return list(self._values)

    def __contains__(self, key):
        return key in self._map


def _row_factory(cursor):
    desc = cursor.description
    if desc is None:
        return lambda values: values
    names = [col.name for col in desc]

    def make(values):
        return Row(zip(names, values))

    return make


def _sql_code_segments(sql_text: str):
    """Yield (is_code, text), keeping strings/comments/dollar bodies opaque."""
    start = 0
    i = 0
    size = len(sql_text)
    while i < size:
        end = None
        if sql_text.startswith("--", i):
            end = sql_text.find("\n", i + 2)
            end = size if end < 0 else end
        elif sql_text.startswith("/*", i):
            close = sql_text.find("*/", i + 2)
            end = size if close < 0 else close + 2
        elif sql_text[i] in "'\"":
            quote = sql_text[i]
            j = i + 1
            while j < size:
                if sql_text[j] == quote:
                    if j + 1 < size and sql_text[j + 1] == quote:
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            end = j
        elif sql_text[i] == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", sql_text[i:])
            if match:
                tag = match.group(0)
                close = sql_text.find(tag, i + len(tag))
                end = size if close < 0 else close + len(tag)
        if end is None:
            i += 1
            continue
        if start < i:
            yield True, sql_text[start:i]
        yield False, sql_text[i:end]
        start = i = end
    if start < size:
        yield True, sql_text[start:]


def _adapt_code(code: str) -> str:
    code = _INSERT_OR_IGNORE.sub("INSERT INTO", code, count=1)
    code = _NAMED.sub(r"%(\1)s", code)
    return code.replace("?", "%s")


def adapt_sql(sql_text: str) -> str:
    """Translate SQLite placeholders without rewriting SQL string literals."""
    transformed = "".join(_adapt_code(part) if is_code else part
                          for is_code, part in _sql_code_segments(sql_text))
    if _INSERT_OR_IGNORE.search("".join(part for is_code, part in _sql_code_segments(sql_text) if is_code)):
        stripped = transformed.rstrip()
        if stripped.endswith(";"):
            stripped = stripped[:-1].rstrip()
        transformed = stripped + " ON CONFLICT DO NOTHING"
    return transformed


def split_sql(script: str) -> list[str]:
    """Split schema statements, including PL/pgSQL dollar-quoted bodies."""
    statements = []
    current = []
    for is_code, part in _sql_code_segments(script):
        if not is_code:
            current.append(part)
            continue
        offset = 0
        for match in re.finditer(";", part):
            current.append(part[offset:match.start()])
            statement = "".join(current).strip()
            if statement and any(line.strip() and not line.strip().startswith("--")
                                 for line in statement.splitlines()):
                statements.append(statement)
            current = []
            offset = match.end()
        current.append(part[offset:])
    rest = "".join(current).strip()
    if rest:
        statements.append(rest)
    return statements


class PgConnection:
    """Minimal facade compatible with sqlite3.Connection (execute/commit/close)."""

    def __init__(self, raw: psycopg.Connection):
        self._raw = raw

    def execute(self, query, params=None):
        adapted = adapt_sql(query)
        if params is None:
            return self._raw.execute(adapted)
        return self._raw.execute(adapted, params)

    def executemany(self, query, params_seq):
        adapted = adapt_sql(query)
        with self._raw.cursor() as cur:
            cur.executemany(adapted, params_seq)
            return cur

    def executescript(self, script: str) -> list:
        """Applies the script statement by statement, each with its own savepoint.

        Without savepoints, a single failing statement aborts the whole transaction
        and the following ones die with InFailedSqlTransaction: the error seen was
        the one from the later statement, not the real one. The schema is idempotent
        and additive, so a one-off failure must not block the rest.
        """
        fallidas = []
        for stmt in split_sql(script):
            self._raw.execute("SAVEPOINT esquema_stmt")
            try:
                self._raw.execute(stmt)
                self._raw.execute("RELEASE SAVEPOINT esquema_stmt")
            except Exception as exc:
                self._raw.execute("ROLLBACK TO SAVEPOINT esquema_stmt")
                fallidas.append(
                    f"{type(exc).__name__}: {str(exc)[:120]} | {' '.join(stmt.split())[:100]}"
                )
        return fallidas

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        try:
            self._raw.rollback()
        except Exception:
            pass
        self._raw.close()

    def cursor(self):
        return self._raw.cursor()


def get_db(path: Path | str | None = None) -> PgConnection:
    """Opens Postgres. `path` isolates a test schema; None uses DB_PATH or public."""
    isolation = path if path is not None else DB_PATH
    schema = schema_name(isolation)
    raw = psycopg.connect(database_url(), row_factory=_row_factory)
    raw.execute("SET timezone TO 'UTC'")
    # Without a commit the session stays "idle in transaction" from the first SET:
    # it holds locks and, if something fails, any following statement dies with
    # InFailedSqlTransaction (that is how init_db broke on startup).
    raw.commit()
    if schema != "public":
        ident = sql.Identifier(schema)
        # `CREATE SCHEMA IF NOT EXISTS` is not atomic across sessions: dashboard and
        # worker start at once and the second one hits pg_namespace_nspname_index.
        # That UniqueViolation aborted the transaction and left the schema unapplied
        # (the "Warning: could not apply the schema" from the deploy).
        try:
            raw.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(ident))
            raw.commit()
        except psycopg.errors.UniqueViolation:
            raw.rollback()  # another session created it first: the schema exists anyway
        # public goes as fallback: the extensions (pg_trgm, unaccent) live there and
        # without it the gin_trgm_ops indexes of an isolated schema do not resolve.
        raw.execute(sql.SQL("SET search_path TO {}, public").format(ident))
        raw.commit()
        _TEST_SCHEMAS.add(schema)
    return PgConnection(raw)


# `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` takes AccessExclusiveLock even when
# the column is already there, and a savepoint does not release that lock.
# Steady-state migration must not emit those statements.
_CREATE_TABLE = re.compile(
    r"^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)",
    re.IGNORECASE,
)
_CREATE_INDEX = re.compile(
    r"^CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)",
    re.IGNORECASE,
)
_ADD_COLUMN = re.compile(
    r"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-z_][a-z0-9_]*)\s+"
    r"ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)",
    re.IGNORECASE,
)
_LOCK_ERRORS = (psycopg.errors.LockNotAvailable, psycopg.errors.DeadlockDetected)
_MIGRATION_ATTEMPTS = 5
_CHECK_CONSTRAINTS = (
    ("scores", "scores_finite_range", "hype BETWEEN 0 AND 10 AND reality BETWEEN 0 AND 10"),
    (
        "enrichments",
        "enrichment_numeric_range",
        "(epss IS NULL OR epss BETWEEN 0 AND 1) AND (tone_score IS NULL OR tone_score BETWEEN 0 AND 10) "
        "AND poc_count >= 0 AND media_count >= 0",
    ),
    ("cves", "cvss_numeric_range", "cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10"),
)


def _index_exists(conn, name: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM pg_indexes
        WHERE schemaname = current_schema() AND indexname = ?
        """,
        (name,),
    ).fetchone()
    return row is not None


def schema_statement_action(conn, statement: str) -> str:
    """'skip' when the object already exists, otherwise 'apply'.

    Called again immediately before each statement so a CREATE TABLE earlier
    in the same migration can make the following ADD COLUMN a no-op.
    """
    compact = " ".join(statement.split())
    created = _CREATE_TABLE.match(compact)
    if created:
        return "skip" if has_table(conn, created.group(1)) else "apply"
    index = _CREATE_INDEX.match(compact)
    if index:
        return "skip" if _index_exists(conn, index.group(1)) else "apply"
    column = _ADD_COLUMN.match(compact)
    if column and column.group(2) in table_columns(conn, column.group(1)):
        return "skip"
    return "apply"


def _apply_schema_statements(conn, script: str) -> list[str]:
    """Run schema.sql one committed statement at a time.

    Per-statement commits release locks before the next table is touched.
    Existing tables, indexes and columns are skipped so a restart does not
    take AccessExclusiveLock on hot relations.
    """
    failures = []
    for stmt in split_sql(script):
        action = schema_statement_action(conn, stmt)
        conn.rollback()
        if action == "skip":
            continue
        try:
            conn.execute(stmt)
            conn.commit()
        except _LOCK_ERRORS:
            conn.rollback()
            raise
        except Exception as exc:
            conn.rollback()
            failures.append(
                f"{type(exc).__name__}: {str(exc)[:120]} | {' '.join(stmt.split())[:100]}"
            )
    return failures


def _ensure_check_constraints(conn) -> None:
    for table, name, expression in _CHECK_CONSTRAINTS:
        exists = conn.execute(
            "SELECT 1 FROM pg_constraint WHERE conname=? AND connamespace=current_schema()::regnamespace",
            (name,),
        ).fetchone()
        conn.rollback()
        if exists:
            continue
        conn.execute(f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({expression}) NOT VALID")
        conn.commit()


def _backfill_priority_available(conn) -> None:
    """One-time copy of snapshot `priority.available` into `scores.priority_available`.

    Rows scored before the column existed keep NULL until the next rescore.
    The chart reads the column, so backfill at startup instead of waiting.
    Rows without a v6 snapshot get TRUE (the chart uses `reality` for them).
    """
    conn.rollback()
    conn.execute(
        "UPDATE scores SET priority_available=true WHERE priority_available IS NULL "
        "AND left(algorithm_version,2)<>'v6'"
    )
    rows = conn.execute(
        """
        SELECT s.cve_id, ev.input_snapshot FROM scores s
        JOIN score_evaluations ev ON ev.cve_id=s.cve_id AND ev.input_hash=s.input_hash
        WHERE s.priority_available IS NULL AND left(s.algorithm_version,2)='v6'
        """
    ).fetchall()
    updates = []
    for row in rows:
        try:
            available = json.loads(row["input_snapshot"] or "{}")["priority"]["available"]
        except (ValueError, TypeError, KeyError):
            available = True
        updates.append((bool(available), row["cve_id"]))
    # Rows without a matching evaluation would be rescanned on every startup.
    conn.execute("UPDATE scores SET priority_available=true WHERE priority_available IS NULL")
    if updates:
        conn.executemany("UPDATE scores SET priority_available=? WHERE cve_id=?", updates)
    conn.commit()


def _one_evaluation_per_cve(conn) -> None:
    """Older databases kept one evaluation per (CVE, input hash).

    They become one per CVE: for each CVE the row matching the current
    `scores.input_hash` stays, or the newest one when none matches. Then the
    primary key is rebuilt. Idempotent: on a database already migrated this is
    one catalog query.
    """
    conn.rollback()
    key = conn.execute(
        """
        SELECT array_agg(a.attname ORDER BY array_position(i.conkey, a.attnum))
        FROM pg_constraint i JOIN pg_attribute a ON a.attrelid=i.conrelid AND a.attnum=ANY(i.conkey)
        WHERE i.conrelid='score_evaluations'::regclass AND i.contype='p'
        """
    ).fetchone()[0]
    if list(key or ()) == ["cve_id"]:
        return
    conn.execute(
        """
        DELETE FROM score_evaluations a USING score_evaluations b, scores s
        WHERE a.cve_id=b.cve_id AND b.cve_id=s.cve_id AND b.input_hash=s.input_hash
          AND a.input_hash<>b.input_hash
        """
    )
    conn.execute(
        """
        DELETE FROM score_evaluations a USING score_evaluations b
        WHERE a.cve_id=b.cve_id AND (a.evaluated_at, a.input_hash) < (b.evaluated_at, b.input_hash)
        """
    )
    conn.execute("DROP INDEX IF EXISTS idx_score_evaluations_evaluated_at")
    conn.execute("ALTER TABLE score_evaluations DROP CONSTRAINT score_evaluations_pkey")
    conn.execute("ALTER TABLE score_evaluations ADD PRIMARY KEY (cve_id)")
    conn.commit()


def _init_db_once(isolation):
    lock_key = f"vulnradar.init_db.{schema_name(isolation)}"
    conn = get_db(isolation)
    locked = False
    try:
        # DDL needs ACCESS EXCLUSIVE when it actually changes a table. Cap the
        # wait so a dashboard query cannot pin startup, then retry outside.
        conn.execute("SET lock_timeout = '10s'")
        conn.commit()
        conn.execute("SELECT pg_advisory_lock(hashtext(?))", (lock_key,))
        conn.commit()
        locked = True
        # pg_trgm backs the schema's gin_trgm_ops indexes. If the role cannot
        # create the extension, continue and let the index statement report it.
        try:
            conn.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public")
            conn.commit()
        except _LOCK_ERRORS:
            conn.rollback()
            raise
        except Exception:
            conn.rollback()
        failures = _apply_schema_statements(conn, SCHEMA_PATH.read_text(encoding="utf-8"))
        if failures:
            raise RuntimeError("Schema incomplete: " + "; ".join(failures))
        _ensure_check_constraints(conn)
        _one_evaluation_per_cve(conn)
        _backfill_priority_available(conn)
        return isolation
    finally:
        try:
            if locked:
                conn.rollback()
                conn.execute("SELECT pg_advisory_unlock(hashtext(?))", (lock_key,))
                conn.commit()
        except Exception:
            pass
        conn.close()


def init_db(path: Path | str | None = None):
    """Apply schema.sql once. Idempotent and safe to call again at startup.

    Hot paths (worker cycles, dashboards, evidence backfill) must not call this.
    Two starters are serialized with a session advisory lock. Lock timeouts and
    deadlocks retry; each statement commits on its own.
    """
    isolation = path if path is not None else DB_PATH
    delay = 2.0
    for attempt in range(1, _MIGRATION_ATTEMPTS + 1):
        try:
            return _init_db_once(isolation)
        except _LOCK_ERRORS as exc:
            if attempt == _MIGRATION_ATTEMPTS:
                raise RuntimeError(f"Could not apply database schema: {exc}") from exc
            time.sleep(delay)
            delay *= 2
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Could not apply database schema: {exc}") from exc


def ensure_cve_stub(conn, cve_id: str) -> None:
    """Minimal parent row so KEV/EPSS/intel signals are not lost before sync.

    Stubs are RESERVED, not PUBLISHED: scoring and the dashboard only cover
    published records. ON CONFLICT DO NOTHING keeps an existing PUBLISHED or
    REJECTED row intact.
    """
    if cve_id:
        ensure_cve_stubs(conn, [cve_id])


def ensure_cve_stubs(conn, cve_ids) -> None:
    ids = sorted({cve for cve in cve_ids if cve})
    if not ids:
        return
    conn.executemany(
        "INSERT INTO cves (cve_id, record_state) VALUES (?, 'RESERVED') "
        "ON CONFLICT (cve_id) DO NOTHING",
        [(cve,) for cve in ids],
    )


def has_table(conn, name: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = current_schema() AND table_name = ?
        """,
        (name,),
    ).fetchone()
    return row is not None


def list_tables(conn) -> set[str]:
    rows = conn.execute(
        """
        SELECT table_name AS name FROM information_schema.tables
        WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
        """
    ).fetchall()
    return {row["name"] for row in rows}


def table_columns(conn, name: str) -> set[str]:
    rows = conn.execute(
        """
        SELECT column_name AS name FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = ?
        """,
        (name,),
    ).fetchall()
    return {row["name"] for row in rows}


def table_indexes(conn, name: str) -> set[str]:
    rows = conn.execute(
        """
        SELECT indexname AS name FROM pg_indexes
        WHERE schemaname = current_schema() AND tablename = ?
        """,
        (name,),
    ).fetchall()
    return {row["name"] for row in rows}


def drop_test_schemas() -> None:
    """Drops only isolation schemas used by this process, never a catalog wildcard."""
    try:
        url = database_url()
    except RuntimeError:
        return
    with psycopg.connect(url, autocommit=True) as conn:
        for name in tuple(_TEST_SCHEMAS):
            if not re.fullmatch(r"t_[0-9a-f]{16}", name):
                continue
            conn.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(name))
            )
            _TEST_SCHEMAS.discard(name)


if __name__ == "__main__":
    init_db()
    print("PostgreSQL: esquema aplicado en", database_url().split("@")[-1])
