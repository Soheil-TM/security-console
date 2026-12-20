"""Postgres storage for console users, sessions, scans, and login attempts."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from security_console.hints import certificate_hint, secret_hint
from security_console.secrets import read_secret as _read_secret

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id bigserial PRIMARY KEY,
        username text NOT NULL UNIQUE,
        email text NOT NULL DEFAULT '',
        password_hash text NOT NULL,
        role text NOT NULL CHECK (
            role IN ('super_admin', 'admin', 'developer', 'viewer')
        ),
        disabled boolean NOT NULL DEFAULT false,
        allow_semgrep boolean NOT NULL DEFAULT true,
        allow_checkov boolean NOT NULL DEFAULT true,
        allow_sonar boolean NOT NULL DEFAULT false,
        allow_sonar_ui boolean NOT NULL DEFAULT false,
        allow_trivy boolean NOT NULL DEFAULT true,
        capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
        first_name text NOT NULL DEFAULT '',
        last_name text NOT NULL DEFAULT '',
        must_change_password boolean NOT NULL DEFAULT false,
        session_version integer NOT NULL DEFAULT 0,
        idle_timeout_minutes integer NOT NULL DEFAULT 15,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS app_flags (
        name text PRIMARY KEY
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS refresh_tokens (
        id bigserial PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users (id),
        token_hash text NOT NULL UNIQUE,
        expires_at timestamptz NOT NULL,
        revoked_at timestamptz,
        last_activity_at timestamptz NOT NULL DEFAULT now(),
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS revoked_access (
        jti text PRIMARY KEY,
        expires_at timestamptz NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS login_attempts (
        id bigserial PRIMARY KEY,
        ip text NOT NULL,
        succeeded boolean NOT NULL,
        attempted_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS login_attempts_ip_time
        ON login_attempts (ip, attempted_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS project_groups (
        id bigserial PRIMARY KEY,
        name text NOT NULL UNIQUE,
        description text NOT NULL DEFAULT '',
        created_by bigint REFERENCES users (id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        id bigserial PRIMARY KEY,
        slug text NOT NULL UNIQUE,
        name text NOT NULL,
        description text NOT NULL DEFAULT '',
        created_by bigint REFERENCES users (id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS project_targets (
        project_id bigint NOT NULL
            REFERENCES projects (id) ON DELETE CASCADE,
        kind text NOT NULL CHECK (kind IN ('repo', 'image')),
        target text NOT NULL,
        target_key text NOT NULL,
        PRIMARY KEY (project_id, kind, target_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS project_targets_key
        ON project_targets (target_key)
    """,
    """
    CREATE TABLE IF NOT EXISTS group_projects (
        group_id bigint NOT NULL
            REFERENCES project_groups (id) ON DELETE CASCADE,
        project_id bigint NOT NULL
            REFERENCES projects (id) ON DELETE CASCADE,
        PRIMARY KEY (group_id, project_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS group_members (
        group_id bigint NOT NULL
            REFERENCES project_groups (id) ON DELETE CASCADE,
        user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        lead boolean NOT NULL DEFAULT false,
        added_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (group_id, user_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS group_members_user
        ON group_members (user_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS group_events (
        id bigserial PRIMARY KEY,
        group_id bigint NOT NULL
            REFERENCES project_groups (id) ON DELETE CASCADE,
        actor text NOT NULL,
        action text NOT NULL,
        detail text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS integrations (
        id bigserial PRIMARY KEY,
        kind text NOT NULL CHECK (kind IN ('gitlab', 'github', 'registry')),
        name text NOT NULL UNIQUE,
        base_url text NOT NULL,
        username text NOT NULL DEFAULT '',
        secret text NOT NULL DEFAULT '',
        ca_cert text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scans (
        id text PRIMARY KEY,
        target text NOT NULL CHECK (target IN ('repo', 'image')),
        repo text NOT NULL DEFAULT '',
        image text NOT NULL DEFAULT '',
        project_id bigint REFERENCES projects (id) ON DELETE SET NULL,
        tools jsonb NOT NULL DEFAULT '[]'::jsonb,
        status text NOT NULL
            CHECK (status IN ('queued', 'running', 'done', 'failed')),
        phase text NOT NULL DEFAULT '',
        error text NOT NULL DEFAULT '',
        failure_reason text NOT NULL DEFAULT '',
        owner text NOT NULL DEFAULT '',
        guest text NOT NULL DEFAULT '',
        guest_ip text NOT NULL DEFAULT '',
        private boolean NOT NULL DEFAULT false,
        requested_sha text NOT NULL DEFAULT '',
        commit_sha text NOT NULL DEFAULT '',
        findings jsonb NOT NULL DEFAULT '[]'::jsonb,
        sonar jsonb,
        priority integer NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        started_at timestamptz,
        finished_at timestamptz
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS scans_status_created
        ON scans (status, priority DESC, created_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS risk_acceptances (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        baseline_scan_id text NOT NULL,
        current_scan_id text NOT NULL,
        commit_sha text NOT NULL DEFAULT '',
        accepted_by text NOT NULL,
        accepted_by_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        reason text NOT NULL,
        remaining_keys jsonb NOT NULL DEFAULT '[]'::jsonb,
        baseline_severity jsonb NOT NULL DEFAULT '{}'::jsonb,
        current_severity jsonb NOT NULL DEFAULT '{}'::jsonb,
        fixed_count integer NOT NULL DEFAULT 0,
        new_count integer NOT NULL DEFAULT 0,
        remaining_count integer NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        revoked_at timestamptz
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS risk_acceptances_project_time
        ON risk_acceptances (project_key, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS risk_acceptances_project_commit
        ON risk_acceptances (project_key, commit_sha)
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_dispositions (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        finding_key text NOT NULL,
        status text NOT NULL
            CHECK (status IN (
                'true_positive',
                'false_positive',
                'risk_proposed',
                'accepted_risk',
                'needs_review',
                'resolved'
            )),
        reason text NOT NULL DEFAULT '',
        assignee_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        updated_by text NOT NULL DEFAULT '',
        updated_by_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        scan_id text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (project_key, finding_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_dispositions_project
        ON finding_dispositions (project_key)
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_dispositions_assignee
        ON finding_dispositions (assignee_user_id)
        WHERE assignee_user_id IS NOT NULL
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_disposition_notes (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        finding_key text NOT NULL,
        status text NOT NULL
            CHECK (status IN (
                'true_positive',
                'false_positive',
                'risk_proposed',
                'accepted_risk',
                'needs_review',
                'resolved'
            )),
        reason text NOT NULL DEFAULT '',
        assignee_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        author_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        author_username text NOT NULL DEFAULT '',
        scan_id text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_disposition_notes_finding
        ON finding_disposition_notes (project_key, finding_key, id DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_class_overrides (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        finding_key text NOT NULL,
        finding_class text NOT NULL
            CHECK (finding_class IN ('security', 'quality', 'operational')),
        reason text NOT NULL DEFAULT '',
        updated_by text NOT NULL DEFAULT '',
        updated_by_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        scan_id text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (project_key, finding_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_class_overrides_project
        ON finding_class_overrides (project_key)
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_class_override_events (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        finding_key text NOT NULL,
        previous_class text NOT NULL DEFAULT '',
        new_class text NOT NULL DEFAULT '',
        reason text NOT NULL DEFAULT '',
        actor_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        actor_username text NOT NULL DEFAULT '',
        scan_id text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_class_override_events_finding
        ON finding_class_override_events (project_key, finding_key, id DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        id bigserial PRIMARY KEY,
        actor_user_id bigint,
        actor_username text NOT NULL DEFAULT '',
        action text NOT NULL,
        target_type text NOT NULL DEFAULT '',
        target_id text NOT NULL DEFAULT '',
        outcome text NOT NULL
            CHECK (outcome IN ('success', 'denied', 'failure')),
        detail jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS audit_events_time
        ON audit_events (created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        id bigserial PRIMARY KEY,
        group_id bigint NOT NULL REFERENCES project_groups (id) ON DELETE CASCADE,
        project_id bigint REFERENCES projects (id) ON DELETE SET NULL,
        title text NOT NULL,
        body text NOT NULL DEFAULT '',
        status text NOT NULL DEFAULT 'open'
            CHECK (status IN (
                'open',
                'in_progress',
                'submitted',
                'approved',
                'rejected',
                'cancelled'
            )),
        creator_user_id bigint NOT NULL REFERENCES users (id),
        assignee_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        version integer NOT NULL DEFAULT 1,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS tasks_group_status
        ON tasks (group_id, status)
    """,
    """
    CREATE TABLE IF NOT EXISTS task_events (
        id bigserial PRIMARY KEY,
        task_id bigint NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
        actor_user_id bigint,
        actor_username text NOT NULL DEFAULT '',
        event text NOT NULL,
        detail jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS task_events_task_time
        ON task_events (task_id, created_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS project_scan_schedules (
        id bigserial PRIMARY KEY,
        project_id bigint NOT NULL UNIQUE
            REFERENCES projects (id) ON DELETE CASCADE,
        enabled boolean NOT NULL DEFAULT true,
        interval_days integer NOT NULL
            CHECK (interval_days >= 1 AND interval_days <= 90),
        tools jsonb NOT NULL DEFAULT '[]'::jsonb,
        next_run_at timestamptz NOT NULL DEFAULT now(),
        last_enqueued_at timestamptz,
        created_by bigint REFERENCES users (id) ON DELETE SET NULL,
        updated_by bigint REFERENCES users (id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS project_scan_schedules_due
        ON project_scan_schedules (next_run_at)
        WHERE enabled
    """,
)


@dataclass(frozen=True)
class DbSettings:
    """Connection settings. Passwords stay out of log messages."""

    app_host: str
    app_user: str
    app_password: str
    app_name: str
    bootstrap_host: str
    bootstrap_user: str
    bootstrap_password: str
    database_url: str


def read_secret(env_name: str, file_env: str) -> str:
    """Return a secret from a file when configured, otherwise from the env."""

    return _read_secret(env_name, file_env)


def load_settings() -> DbSettings:
    """Build connection settings from the environment or secret files."""

    return DbSettings(
        app_host=os.environ.get("CONSOLE_DB_HOST", "db"),
        app_user=os.environ.get("CONSOLE_DB_USER", "console"),
        app_password=read_secret(
            "CONSOLE_DB_PASSWORD",
            "CONSOLE_DB_PASSWORD_FILE",
        ),
        app_name=os.environ.get("CONSOLE_DB_NAME", "security_console_db"),
        bootstrap_host=os.environ.get("CONSOLE_DB_HOST", "db"),
        bootstrap_user=os.environ.get("CONSOLE_DB_BOOTSTRAP_USER", "console"),
        bootstrap_password=read_secret(
            "CONSOLE_DB_BOOTSTRAP_PASSWORD",
            "CONSOLE_DB_BOOTSTRAP_PASSWORD_FILE",
        ),
        database_url=os.environ.get("DATABASE_URL", "").strip(),
    )


def connect() -> psycopg.Connection[dict[str, Any]]:
    """Open one application connection. Caller closes it.

    When ``CONSOLE_ALLOW_TEST_DB_WIPE=1`` (pytest), refuse the live
    ``security_console_db`` name so a missing env var cannot fall back to
    production data. Unreachable disposable DBs fail closed (no live retry).
    """

    settings = load_settings()
    if settings.database_url:
        _reject_live_db_when_testing(settings.database_url, via_url=True)
        return psycopg.connect(
            settings.database_url,
            connect_timeout=5,
            row_factory=dict_row,
        )
    if not settings.app_password:
        raise RuntimeError("console database password is not configured")
    _reject_live_db_when_testing(settings.app_name, via_url=False)
    return psycopg.connect(
        host=settings.app_host,
        port=5432,
        user=settings.app_user,
        password=settings.app_password,
        dbname=settings.app_name,
        connect_timeout=5,
        row_factory=dict_row,
    )


def ensure_database() -> None:
    """Create the dedicated role and database when bootstrap credentials exist.

    Compose creates that role itself, so this step stays idle unless a
    bootstrap password is set. The running console then connects as ``console``.
    """

    settings = load_settings()
    if settings.database_url or not settings.bootstrap_password:
        return
    if not settings.app_password:
        raise RuntimeError("console database password is not configured")
    with psycopg.connect(
        host=settings.bootstrap_host,
        port=5432,
        user=settings.bootstrap_user,
        password=settings.bootstrap_password,
        dbname="postgres",
        connect_timeout=5,
        autocommit=True,
    ) as conn:
        role = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s",
            (settings.app_user,),
        ).fetchone()
        password = _sql_literal(settings.app_password)
        if role is None:
            conn.execute(
                "CREATE ROLE "
                + _ident(settings.app_user)
                + " LOGIN PASSWORD "
                + password
            )
        else:
            conn.execute(
                "ALTER ROLE "
                + _ident(settings.app_user)
                + " PASSWORD "
                + password
            )
        database = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s",
            (settings.app_name,),
        ).fetchone()
        if database is None:
            conn.execute(
                "CREATE DATABASE "
                + _ident(settings.app_name)
                + " OWNER "
                + _ident(settings.app_user)
            )
        conn.execute(
            "REVOKE ALL ON DATABASE "
            + _ident(settings.app_name)
            + " FROM PUBLIC"
        )
        conn.execute(
            "GRANT CONNECT, TEMP ON DATABASE "
            + _ident(settings.app_name)
            + " TO "
            + _ident(settings.app_user)
        )


def _ident(value: str) -> str:
    """Quote a SQL identifier that is restricted to a safe alphabet."""

    if not value or any(ch not in "abcdefghijklmnopqrstuvwxyz_" for ch in value):
        raise RuntimeError("database identifier is not allowed")
    return value


def _sql_literal(value: str) -> str:
    """Return a standard SQL string literal.

    ``CREATE ROLE ... PASSWORD`` does not accept a bound parameter, so the
    password is escaped here and never concatenated raw.
    """

    if any(ord(ch) < 32 for ch in value):
        raise RuntimeError("database password contains a control character")
    return "'" + value.replace("'", "''") + "'"


MIGRATIONS = (
    """
    ALTER TABLE users ADD COLUMN IF NOT EXISTS email text NOT NULL DEFAULT ''
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS allow_semgrep boolean NOT NULL DEFAULT true
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS allow_checkov boolean NOT NULL DEFAULT true
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS allow_sonar boolean NOT NULL DEFAULT false
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS allow_trivy boolean NOT NULL DEFAULT true
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS must_change_password boolean
        NOT NULL DEFAULT false
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS session_version integer
        NOT NULL DEFAULT 0
    """,
    """
    DO $$
    DECLARE constraint_name text;
    BEGIN
        FOR constraint_name IN
            SELECT conname
            FROM pg_constraint
            WHERE conrelid = 'users'::regclass
              AND contype = 'c'
              AND pg_get_constraintdef(oid) ILIKE '%role%'
        LOOP
            EXECUTE format(
                'ALTER TABLE users DROP CONSTRAINT %I',
                constraint_name
            );
        END LOOP;
    END $$
    """,
    """
    ALTER TABLE users
        ADD CONSTRAINT users_role_check
        CHECK (role IN ('super_admin', 'admin', 'developer', 'viewer'))
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS capabilities jsonb
        NOT NULL DEFAULT '{}'::jsonb
    """,
    """
    UPDATE users
    SET allow_semgrep = true,
        allow_checkov = true,
        allow_sonar = true,
        allow_trivy = true
    WHERE role IN ('admin', 'super_admin')
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS allow_sonar_ui boolean NOT NULL DEFAULT false
    """,
    """
    UPDATE users
    SET allow_sonar_ui = true
    WHERE role IN ('admin', 'super_admin')
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS idle_timeout_minutes integer
        NOT NULL DEFAULT 15
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS first_name text NOT NULL DEFAULT ''
    """,
    """
    ALTER TABLE users
        ADD COLUMN IF NOT EXISTS last_name text NOT NULL DEFAULT ''
    """,
    """
    DO $$
    BEGIN
        IF NOT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conname = 'users_idle_timeout_check'
        ) THEN
            ALTER TABLE users
                ADD CONSTRAINT users_idle_timeout_check
                CHECK (idle_timeout_minutes IN (5, 15, 30, 60));
        END IF;
    END $$
    """,
    """
    ALTER TABLE refresh_tokens
        ADD COLUMN IF NOT EXISTS last_activity_at timestamptz
        NOT NULL DEFAULT now()
    """,
    """
    ALTER TABLE refresh_tokens
        ADD COLUMN IF NOT EXISTS created_at timestamptz
        NOT NULL DEFAULT now()
    """,
    """
    ALTER TABLE scans
        ADD COLUMN IF NOT EXISTS project_id bigint
        REFERENCES projects (id) ON DELETE SET NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS scans_project_id
        ON scans (project_id)
    """,
    """
    ALTER TABLE risk_acceptances
        ADD COLUMN IF NOT EXISTS triage_snapshot jsonb
        NOT NULL DEFAULT '{}'::jsonb
    """,
    """
    ALTER TABLE scans
        ADD COLUMN IF NOT EXISTS tool_results jsonb
        NOT NULL DEFAULT '[]'::jsonb
    """,
    """
    ALTER TABLE risk_acceptances
        ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT ''
    """,
    """
    ALTER TABLE risk_acceptances
        ADD COLUMN IF NOT EXISTS executed_at timestamptz
    """,
    """
    DO $$
    DECLARE constraint_name text;
    BEGIN
        FOR constraint_name IN
            SELECT conname
            FROM pg_constraint
            WHERE conrelid = 'finding_dispositions'::regclass
              AND contype = 'c'
              AND pg_get_constraintdef(oid) ILIKE '%status%'
        LOOP
            EXECUTE format(
                'ALTER TABLE finding_dispositions DROP CONSTRAINT %I',
                constraint_name
            );
        END LOOP;
    END $$
    """,
    """
    ALTER TABLE finding_dispositions
        ADD CONSTRAINT finding_dispositions_status_check
        CHECK (status IN (
            'true_positive',
            'false_positive',
            'risk_proposed',
            'accepted_risk',
            'needs_review',
            'resolved'
        ))
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_disposition_notes (
        id bigserial PRIMARY KEY,
        project_key text NOT NULL,
        finding_key text NOT NULL,
        status text NOT NULL
            CHECK (status IN (
                'true_positive',
                'false_positive',
                'risk_proposed',
                'accepted_risk',
                'needs_review',
                'resolved'
            )),
        reason text NOT NULL DEFAULT '',
        assignee_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        author_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
        author_username text NOT NULL DEFAULT '',
        scan_id text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS finding_disposition_notes_finding
        ON finding_disposition_notes (project_key, finding_key, id DESC)
    """,
    """
    INSERT INTO finding_disposition_notes (
        project_key, finding_key, status, reason, assignee_user_id,
        author_user_id, author_username, scan_id, created_at
    )
    SELECT d.project_key, d.finding_key, d.status, d.reason, d.assignee_user_id,
           d.updated_by_user_id, d.updated_by, d.scan_id, d.updated_at
    FROM finding_dispositions AS d
    WHERE NOT EXISTS (
        SELECT 1
        FROM finding_disposition_notes AS n
        WHERE n.project_key = d.project_key
          AND n.finding_key = d.finding_key
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sonar_repo_keys (
        repo_key text PRIMARY KEY,
        sonar_project_key text NOT NULL UNIQUE,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS project_gitlab_links (
        project_id bigint NOT NULL UNIQUE
            REFERENCES projects (id) ON DELETE CASCADE,
        gitlab_base_url text NOT NULL,
        gitlab_project_id bigint NOT NULL,
        gitlab_path text NOT NULL DEFAULT '',
        last_seen_at timestamptz NOT NULL DEFAULT now(),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (gitlab_base_url, gitlab_project_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS project_gitlab_links_lookup
        ON project_gitlab_links (gitlab_base_url, gitlab_project_id)
    """,
    """
    ALTER TABLE scans
        ADD COLUMN IF NOT EXISTS ci_meta jsonb
        NOT NULL DEFAULT '{}'::jsonb
    """,
    """
    CREATE TABLE IF NOT EXISTS ci_api_tokens (
        id bigserial PRIMARY KEY,
        name text NOT NULL,
        prefix text NOT NULL,
        token_hash text NOT NULL,
        created_by bigint REFERENCES users (id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz,
        last_used_at timestamptz,
        revoked_at timestamptz,
        gitlab_path_prefix text NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ci_api_tokens_prefix_uidx
        ON ci_api_tokens (prefix)
    """,
    """
    CREATE INDEX IF NOT EXISTS ci_api_tokens_active_idx
        ON ci_api_tokens (id)
        WHERE revoked_at IS NULL
    """,
    """
    UPDATE users
    SET allow_sonar_ui = (role = 'super_admin')
    """,
    """
    DO $$
    DECLARE constraint_name text;
    BEGIN
        FOR constraint_name IN
            SELECT conname
            FROM pg_constraint
            WHERE conrelid = 'integrations'::regclass
              AND contype = 'c'
              AND pg_get_constraintdef(oid) ILIKE '%kind%'
        LOOP
            EXECUTE format(
                'ALTER TABLE integrations DROP CONSTRAINT %I',
                constraint_name
            );
        END LOOP;
    END $$
    """,
    """
    ALTER TABLE integrations
        ADD CONSTRAINT integrations_kind_check
        CHECK (kind IN ('gitlab', 'github', 'registry'))
    """,
    """
    DO $$
    DECLARE constraint_name text;
    BEGIN
        FOR constraint_name IN
            SELECT conname
            FROM pg_constraint
            WHERE conrelid = 'finding_disposition_notes'::regclass
              AND contype = 'c'
              AND pg_get_constraintdef(oid) ILIKE '%status%'
        LOOP
            EXECUTE format(
                'ALTER TABLE finding_disposition_notes DROP CONSTRAINT %I',
                constraint_name
            );
        END LOOP;
    END $$
    """,
    """
    ALTER TABLE finding_disposition_notes
        ADD CONSTRAINT finding_disposition_notes_status_check
        CHECK (status IN (
            'true_positive',
            'false_positive',
            'risk_proposed',
            'accepted_risk',
            'needs_review',
            'resolved'
        ))
    """,
    """
    ALTER TABLE finding_disposition_notes
        ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT ''
    """,
    """
    ALTER TABLE finding_class_override_events
        ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT ''
    """,
    """
    ALTER TABLE tasks
        ADD COLUMN IF NOT EXISTS priority text NOT NULL DEFAULT 'normal'
        CHECK (priority IN ('low', 'normal', 'high', 'urgent'))
    """,
    """
    ALTER TABLE tasks ADD COLUMN IF NOT EXISTS due_date date
    """,
)


def prepare_database() -> None:
    """Create tables. Scan rows may also exist as JSON files until migrated.

    RBAC U1 data mapping runs in the same transaction as schema migrations so
    a validation failure rolls back DDL+data together. It is idempotent via
    ``app_flags.rbac_roles_u1_v1`` on this connection (not a separate commit).
    """

    from security_console.rbac_migrate import apply_rbac_u1

    ensure_database()
    with connect() as conn:
        for statement in SCHEMA:
            conn.execute(statement)
        for statement in MIGRATIONS:
            conn.execute(statement)
        _migrate_legacy_group_projects(conn)
        apply_rbac_u1(conn)
        conn.commit()


def _column_exists(
    conn: psycopg.Connection[dict[str, Any]],
    table: str,
    column: str,
) -> bool:
    row = conn.execute(
        """
        SELECT 1 AS found
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = %s
          AND column_name = %s
        LIMIT 1
        """,
        (table, column),
    ).fetchone()
    return row is not None


def _slugify_base(value: str) -> str:
    """Build a URL-safe slug stem from a name or target path."""

    text = value.strip().lower()
    for sep in ("/", ":", ".", "_", " "):
        text = text.replace(sep, "-")
    cleaned = "".join(ch if ch.isalnum() or ch == "-" else "" for ch in text)
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    cleaned = cleaned.strip("-")
    return cleaned[:60] or "project"


def _unique_slug(
    conn: psycopg.Connection[dict[str, Any]],
    base: str,
    taken: set[str],
) -> str:
    stem = _slugify_base(base)
    candidate = stem
    index = 2
    while candidate in taken:
        suffix = f"-{index}"
        candidate = (stem[: max(1, 60 - len(suffix))] + suffix).strip("-")
        index += 1
    taken.add(candidate)
    return candidate


def _migrate_legacy_group_projects(
    conn: psycopg.Connection[dict[str, Any]],
) -> None:
    """Turn legacy group_projects (key/kind/target) into projects + links."""

    if not _column_exists(conn, "group_projects", "project_key"):
        return
    rows = [
        dict(row)
        for row in conn.execute(
            """
            SELECT group_id, project_key, kind, target
            FROM group_projects
            ORDER BY group_id, kind, target
            """
        ).fetchall()
    ]
    existing_slugs = {
        str(row["slug"])
        for row in conn.execute("SELECT slug FROM projects").fetchall()
    }
    key_to_project: dict[str, int] = {
        str(row["target_key"]): int(row["project_id"])
        for row in conn.execute(
            "SELECT target_key, project_id FROM project_targets"
        ).fetchall()
    }
    links: set[tuple[int, int]] = set()
    for row in rows:
        target_key = str(row.get("project_key") or "")
        if not target_key:
            continue
        project_id = key_to_project.get(target_key)
        if project_id is None:
            kind = str(row.get("kind") or "repo")
            target = str(row.get("target") or "")
            leaf = target.rsplit("/", 1)[-1]
            if leaf.lower().endswith(".git"):
                leaf = leaf[:-4]
            if kind == "image":
                leaf = target.split("/")[-1] or target
            slug = _unique_slug(conn, leaf or target_key, existing_slugs)
            created = conn.execute(
                """
                INSERT INTO projects (slug, name, description)
                VALUES (%s, %s, %s)
                RETURNING id
                """,
                (slug, leaf or slug, "Migrated from group attachment."),
            ).fetchone()
            if created is None:
                raise RuntimeError("project migration insert failed")
            project_id = int(created["id"])
            conn.execute(
                """
                INSERT INTO project_targets (project_id, kind, target, target_key)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (project_id, kind, target, target_key),
            )
            key_to_project[target_key] = project_id
            conn.execute(
                """
                UPDATE risk_acceptances
                SET project_key = %s
                WHERE project_key = %s
                """,
                (slug, target_key),
            )
            conn.execute(
                """
                UPDATE scans AS s
                SET project_id = %s
                WHERE s.project_id IS NULL
                  AND (
                    (s.target = 'image' AND lower('image:' || s.image) = %s)
                    OR (
                        s.target = 'repo'
                        AND lower(
                            rtrim(
                                CASE
                                    WHEN right(lower(s.repo), 4) = '.git'
                                    THEN left(s.repo, length(s.repo) - 4)
                                    ELSE s.repo
                                END,
                                '/'
                            )
                        ) = %s
                    )
                  )
                """,
                (project_id, target_key, target_key),
            )
        links.add((int(row["group_id"]), project_id))
    conn.execute(
        """
        CREATE TABLE group_projects_new (
            group_id bigint NOT NULL
                REFERENCES project_groups (id) ON DELETE CASCADE,
            project_id bigint NOT NULL
                REFERENCES projects (id) ON DELETE CASCADE,
            PRIMARY KEY (group_id, project_id)
        )
        """
    )
    for group_id, project_id in sorted(links):
        conn.execute(
            """
            INSERT INTO group_projects_new (group_id, project_id)
            VALUES (%s, %s)
            """,
            (group_id, project_id),
        )
    conn.execute("DROP TABLE group_projects")
    conn.execute("ALTER TABLE group_projects_new RENAME TO group_projects")


def _stamp(value: Any) -> str:
    """Format a timestamptz the way the scan API has always returned times."""

    if value is None:
        return ""
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    text = str(value).strip()
    return text


def _parse_stamp(value: Any) -> datetime | None:
    """Parse the console's UTC stamp, or an ISO timestamptz string."""

    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith(" UTC"):
        text = text[: -len(" UTC")]
        try:
            return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


_SCAN_SELECT = """
    SELECT s.id, s.target, s.repo, s.image, s.project_id, s.tools, s.status,
           s.phase, s.error, s.failure_reason, s.owner, s.guest, s.guest_ip,
           s.private, s.requested_sha, s.commit_sha, s.findings, s.sonar,
           s.tool_results, s.ci_meta, s.priority, s.created_at, s.started_at,
           s.finished_at,
           p.slug AS project_slug, p.name AS project_name
    FROM scans AS s
    LEFT JOIN projects AS p ON p.id = s.project_id
"""


def scan_from_row(row: dict[str, Any]) -> dict[str, Any]:
    """Turn a scans table row into the in-memory scan dict the API uses."""

    tools = row.get("tools") or []
    if isinstance(tools, str):
        tools = json.loads(tools)
    findings = row.get("findings") or []
    if isinstance(findings, str):
        findings = json.loads(findings)
    tool_results = row.get("tool_results") or []
    if isinstance(tool_results, str):
        tool_results = json.loads(tool_results)
    ci_meta = row.get("ci_meta") or {}
    if isinstance(ci_meta, str):
        ci_meta = json.loads(ci_meta)
    if not isinstance(ci_meta, dict):
        ci_meta = {}
    sonar = row.get("sonar")
    if isinstance(sonar, str):
        sonar = json.loads(sonar)
    item: dict[str, Any] = {
        "id": str(row["id"]),
        "target": str(row.get("target") or "repo"),
        "repo": str(row.get("repo") or ""),
        "image": str(row.get("image") or ""),
        "tools": list(tools),
        "status": str(row.get("status") or ""),
        "phase": str(row.get("phase") or ""),
        "error": str(row.get("error") or ""),
        "failure_reason": str(row.get("failure_reason") or ""),
        "owner": str(row.get("owner") or ""),
        "requested_sha": str(row.get("requested_sha") or ""),
        "commit_sha": str(row.get("commit_sha") or ""),
        "findings": list(findings),
        "tool_results": list(tool_results),
        "ci_meta": dict(ci_meta),
        "sonar": sonar,
        "priority": int(row.get("priority") or 0),
        "created_at": _stamp(row.get("created_at")),
        "finished_at": _stamp(row.get("finished_at")),
        "started_at": _stamp(row.get("started_at")),
    }
    project_id = row.get("project_id")
    if project_id is not None:
        item["project_id"] = int(project_id)
    slug = str(row.get("project_slug") or "")
    if slug:
        item["project_slug"] = slug
        item["project_name"] = str(row.get("project_name") or slug)
    guest = str(row.get("guest") or "")
    if guest:
        item["guest"] = guest
        item["guest_ip"] = str(row.get("guest_ip") or "")
        item["private"] = bool(row.get("private"))
    return item


def list_scan_rows() -> list[dict[str, Any]]:
    """Return every stored scan as API dicts, newest first."""

    with connect() as conn:
        rows = conn.execute(
            _SCAN_SELECT + " ORDER BY s.created_at DESC"
        ).fetchall()
        conn.commit()
    return [scan_from_row(dict(row)) for row in rows]


def list_ci_reuse_candidates(project_id: int, recent_hours: int) -> list[dict[str, Any]]:
    """Read active or reusable completed scans from the shared queue."""
    with connect() as conn:
        rows = conn.execute(
            _SCAN_SELECT + """
            WHERE (s.project_id = %s OR s.project_id IS NULL)
              AND (s.status IN ('queued', 'running')
                   OR (s.status = 'done' AND %s > 0
                       AND COALESCE(s.finished_at, s.created_at) >=
                           now() - %s * interval '1 hour'))
            """,
            (project_id, recent_hours, recent_hours),
        ).fetchall()
    return [scan_from_row(dict(row)) for row in rows]


def latest_finished_for_projects(project_ids: list[int]) -> list[dict[str, Any]]:
    """Newest done or failed scan for each project target. Findings stay in the database."""

    ids = [int(item) for item in project_ids]
    if not ids:
        return []
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT ON (project_id, target, repo, image)
                id, project_id, target, repo, image, tools, tool_results,
                status, error, failure_reason
            FROM scans
            WHERE project_id = ANY(%s)
              AND status IN ('done', 'failed')
            ORDER BY project_id, target, repo, image, created_at DESC
            """,
            (ids,),
        ).fetchall()
        conn.commit()
    found: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        tools = item.get("tools") or []
        if isinstance(tools, str):
            tools = json.loads(tools)
        results = item.get("tool_results") or []
        if isinstance(results, str):
            results = json.loads(results)
        found.append(
            {
                "id": str(item.get("id") or ""),
                "project_id": int(item["project_id"]),
                "target": str(item.get("target") or ""),
                "repo": str(item.get("repo") or ""),
                "image": str(item.get("image") or ""),
                "tools": list(tools) if isinstance(tools, list) else [],
                "tool_results": list(results) if isinstance(results, list) else [],
                "status": str(item.get("status") or ""),
                "error": str(item.get("error") or ""),
                "failure_reason": str(item.get("failure_reason") or ""),
            }
        )
    return found


def get_scan_row(scan_id: str) -> dict[str, Any] | None:
    """Return one scan, or None."""

    with connect() as conn:
        row = conn.execute(
            _SCAN_SELECT + " WHERE s.id = %s",
            (scan_id,),
        ).fetchone()
        conn.commit()
    return scan_from_row(dict(row)) if row else None


def count_queued_scans() -> int:
    """Return how many scans are waiting to run."""

    with connect() as conn:
        row = conn.execute(
            "SELECT count(*) AS n FROM scans WHERE status = 'queued'"
        ).fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def upsert_scan(item: dict[str, Any]) -> None:
    """Insert or replace one scan row from an API-shaped dict."""

    created = _parse_stamp(item.get("created_at")) or datetime.now(UTC)
    started = _parse_stamp(item.get("started_at"))
    finished = _parse_stamp(item.get("finished_at"))
    project_id = item.get("project_id")
    project_value = int(project_id) if project_id is not None else None
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO scans (
                id, target, repo, image, project_id, tools, status, phase, error,
                failure_reason, owner, guest, guest_ip, private,
                requested_sha, commit_sha, findings, sonar, tool_results, ci_meta,
                priority, created_at, started_at, finished_at
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s
            )
            ON CONFLICT (id) DO UPDATE SET
                target = EXCLUDED.target,
                repo = EXCLUDED.repo,
                image = EXCLUDED.image,
                project_id = EXCLUDED.project_id,
                tools = EXCLUDED.tools,
                status = EXCLUDED.status,
                phase = EXCLUDED.phase,
                error = EXCLUDED.error,
                failure_reason = EXCLUDED.failure_reason,
                owner = EXCLUDED.owner,
                guest = EXCLUDED.guest,
                guest_ip = EXCLUDED.guest_ip,
                private = EXCLUDED.private,
                requested_sha = EXCLUDED.requested_sha,
                commit_sha = EXCLUDED.commit_sha,
                findings = EXCLUDED.findings,
                sonar = EXCLUDED.sonar,
                tool_results = EXCLUDED.tool_results,
                ci_meta = EXCLUDED.ci_meta,
                priority = EXCLUDED.priority,
                created_at = EXCLUDED.created_at,
                started_at = EXCLUDED.started_at,
                finished_at = EXCLUDED.finished_at
            """,
            (
                str(item["id"]),
                str(item.get("target") or "repo"),
                str(item.get("repo") or ""),
                str(item.get("image") or ""),
                project_value,
                Jsonb(list(item.get("tools") or [])),
                str(item.get("status") or "queued"),
                str(item.get("phase") or ""),
                str(item.get("error") or ""),
                str(item.get("failure_reason") or ""),
                str(item.get("owner") or ""),
                str(item.get("guest") or ""),
                str(item.get("guest_ip") or ""),
                bool(item.get("private")),
                str(item.get("requested_sha") or ""),
                str(item.get("commit_sha") or ""),
                Jsonb(list(item.get("findings") or [])),
                Jsonb(item["sonar"]) if item.get("sonar") is not None else None,
                Jsonb(list(item.get("tool_results") or [])),
                Jsonb(
                    item.get("ci_meta")
                    if isinstance(item.get("ci_meta"), dict)
                    else {}
                ),
                int(0 if item.get("priority") is None else item.get("priority")),
                created,
                started,
                finished,
            ),
        )
        conn.commit()


def delete_scan_row(scan_id: str) -> None:
    """Remove one scan row."""

    with connect() as conn:
        conn.execute("DELETE FROM scans WHERE id = %s", (scan_id,))
        conn.commit()


def claim_next_queued() -> dict[str, Any] | None:
    """Mark the oldest queued scan as running when none is already running."""

    with connect() as conn:
        busy = conn.execute(
            "SELECT 1 AS found FROM scans WHERE status = 'running' LIMIT 1"
        ).fetchone()
        if busy is not None:
            conn.commit()
            return None
        row = conn.execute(
            """
            SELECT id FROM scans
            WHERE status = 'queued'
            ORDER BY priority DESC, created_at ASC
            FOR UPDATE SKIP LOCKED
            LIMIT 1
            """
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        scan_id = str(row["id"])
        updated = conn.execute(
            """
            UPDATE scans
            SET status = 'running',
                started_at = now(),
                phase = CASE
                    WHEN target = 'image' THEN 'Trivy'
                    ELSE 'clone'
                END
            WHERE id = %s
            RETURNING id
            """,
            (scan_id,),
        ).fetchone()
        conn.commit()
    if updated is None:
        return None
    return get_scan_row(str(updated["id"]))


def fail_running_scans(message: str) -> list[str]:
    """Mark every running scan failed. Kept for tests / emergency ops."""

    with connect() as conn:
        rows = conn.execute(
            """
            UPDATE scans
            SET status = 'failed',
                phase = '',
                error = %s,
                finished_at = now()
            WHERE status = 'running'
            RETURNING id
            """,
            (message[:2000],),
        ).fetchall()
        conn.commit()
    return [str(row["id"]) for row in rows]


def ensure_sonar_repo_key(repo_key: str, sonar_project_key: str) -> str:
    """Persist the mapping for one repo. Returns the stored Sonar project key.

    Inserts on first sight. A rename of the git URL is a new repo_key; the old
    mapping is left untouched.
    """

    key = str(repo_key or "").strip().lower()
    sonar = str(sonar_project_key or "").strip()
    if not key or not sonar:
        raise RuntimeError("Sonar repository key is incomplete.")
    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO sonar_repo_keys (repo_key, sonar_project_key)
            VALUES (%s, %s)
            ON CONFLICT (repo_key) DO UPDATE
                SET repo_key = EXCLUDED.repo_key
            RETURNING sonar_project_key
            """,
            (key, sonar),
        ).fetchone()
        conn.commit()
    if row is None:
        return sonar
    return str(row["sonar_project_key"])


def get_sonar_repo_key(repo_key: str) -> str | None:
    """Return the stored Sonar project key for a normalized repo, if any."""

    key = str(repo_key or "").strip().lower()
    if not key:
        return None
    with connect() as conn:
        row = conn.execute(
            """
            SELECT sonar_project_key
            FROM sonar_repo_keys
            WHERE repo_key = %s
            """,
            (key,),
        ).fetchone()
        conn.commit()
    if row is None:
        return None
    return str(row["sonar_project_key"] or "") or None


def count_users() -> int:
    """Return how many console accounts exist."""

    with connect() as conn:
        row = conn.execute("SELECT count(*) AS n FROM users").fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def insert_user(
    username: str,
    password_hash: str,
    role: str,
    email: str = "",
    allow_semgrep: bool = True,
    allow_checkov: bool = True,
    allow_sonar: bool = False,
    allow_trivy: bool = True,
    must_change_password: bool = False,
    allow_sonar_ui: bool = False,
    first_name: str = "",
    last_name: str = "",
    capabilities: dict[str, Any] | None = None,
) -> int:
    """Insert one account and return its id."""

    caps = capabilities if isinstance(capabilities, dict) else {}
    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, role,
                allow_semgrep, allow_checkov, allow_sonar, allow_trivy,
                allow_sonar_ui, must_change_password, first_name, last_name,
                capabilities
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                username,
                email,
                password_hash,
                role,
                allow_semgrep,
                allow_checkov,
                allow_sonar,
                allow_trivy,
                allow_sonar_ui,
                must_change_password,
                first_name,
                last_name,
                Jsonb(caps),
            ),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("user insert did not return an id")
    return int(row["id"])


def find_user(username: str) -> dict[str, Any] | None:
    """Return one account, including the password hash, or None."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, username, email, first_name, last_name,
                   password_hash, role, disabled,
                   allow_semgrep, allow_checkov, allow_sonar, allow_trivy,
                   allow_sonar_ui, must_change_password, session_version,
                   idle_timeout_minutes, capabilities
            FROM users
            WHERE username = %s
            """,
            (username,),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def find_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Return one account without the password hash, or None."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, username, email, first_name, last_name, role, disabled,
                   allow_semgrep, allow_checkov, allow_sonar,
                   allow_trivy, allow_sonar_ui, must_change_password,
                   session_version, idle_timeout_minutes, created_at,
                   capabilities
            FROM users
            WHERE id = %s
            """,
            (user_id,),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    """Return every account without password hashes."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, username, email, first_name, last_name, role, disabled,
                   allow_semgrep, allow_checkov, allow_sonar,
                   allow_trivy, allow_sonar_ui, created_at, capabilities
            FROM users
            ORDER BY username
            """
        ).fetchall()
        conn.commit()
    return [dict(row) for row in rows]


def count_other_admins(user_id: int) -> int:
    """Count active org admins other than this account."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT count(*) AS n
            FROM users
            WHERE role = 'admin' AND disabled = false AND id <> %s
            """,
            (user_id,),
        ).fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def count_other_super_admins(user_id: int) -> int:
    """Count active super_admins other than this account."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT count(*) AS n
            FROM users
            WHERE role = 'super_admin' AND disabled = false AND id <> %s
            """,
            (user_id,),
        ).fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def update_user(
    user_id: int,
    username: str,
    email: str,
    role: str,
    disabled: bool,
    allow_semgrep: bool,
    allow_checkov: bool,
    allow_sonar: bool,
    allow_trivy: bool,
    password_hash: str | None,
    allow_sonar_ui: bool = False,
    first_name: str = "",
    last_name: str = "",
    must_change_password: bool = False,
    capabilities: dict[str, Any] | None = None,
) -> None:
    """Replace the editable fields of one account.

    When ``capabilities`` is ``None``, the stored JSON map is left unchanged.
    """

    with connect() as conn:
        if password_hash is None and capabilities is None:
            conn.execute(
                """
                UPDATE users
                SET username = %s, email = %s, role = %s, disabled = %s,
                    allow_semgrep = %s, allow_checkov = %s,
                    allow_sonar = %s, allow_trivy = %s,
                    allow_sonar_ui = %s,
                    first_name = %s, last_name = %s
                WHERE id = %s
                """,
                (
                    username,
                    email,
                    role,
                    disabled,
                    allow_semgrep,
                    allow_checkov,
                    allow_sonar,
                    allow_trivy,
                    allow_sonar_ui,
                    first_name,
                    last_name,
                    user_id,
                ),
            )
        elif password_hash is None:
            conn.execute(
                """
                UPDATE users
                SET username = %s, email = %s, role = %s, disabled = %s,
                    allow_semgrep = %s, allow_checkov = %s,
                    allow_sonar = %s, allow_trivy = %s,
                    allow_sonar_ui = %s,
                    first_name = %s, last_name = %s,
                    capabilities = %s
                WHERE id = %s
                """,
                (
                    username,
                    email,
                    role,
                    disabled,
                    allow_semgrep,
                    allow_checkov,
                    allow_sonar,
                    allow_trivy,
                    allow_sonar_ui,
                    first_name,
                    last_name,
                    Jsonb(capabilities if isinstance(capabilities, dict) else {}),
                    user_id,
                ),
            )
        elif capabilities is None:
            conn.execute(
                """
                UPDATE users
                SET username = %s, email = %s, role = %s, disabled = %s,
                    allow_semgrep = %s, allow_checkov = %s,
                    allow_sonar = %s, allow_trivy = %s,
                    allow_sonar_ui = %s,
                    first_name = %s, last_name = %s,
                    password_hash = %s,
                    must_change_password = %s,
                    session_version = session_version + 1
                WHERE id = %s
                """,
                (
                    username,
                    email,
                    role,
                    disabled,
                    allow_semgrep,
                    allow_checkov,
                    allow_sonar,
                    allow_trivy,
                    allow_sonar_ui,
                    first_name,
                    last_name,
                    password_hash,
                    must_change_password,
                    user_id,
                ),
            )
            _revoke_refresh_conn(conn, user_id)
        else:
            conn.execute(
                """
                UPDATE users
                SET username = %s, email = %s, role = %s, disabled = %s,
                    allow_semgrep = %s, allow_checkov = %s,
                    allow_sonar = %s, allow_trivy = %s,
                    allow_sonar_ui = %s,
                    first_name = %s, last_name = %s,
                    password_hash = %s,
                    must_change_password = %s,
                    session_version = session_version + 1,
                    capabilities = %s
                WHERE id = %s
                """,
                (
                    username,
                    email,
                    role,
                    disabled,
                    allow_semgrep,
                    allow_checkov,
                    allow_sonar,
                    allow_trivy,
                    allow_sonar_ui,
                    first_name,
                    last_name,
                    password_hash,
                    must_change_password,
                    Jsonb(capabilities if isinstance(capabilities, dict) else {}),
                    user_id,
                ),
            )
            _revoke_refresh_conn(conn, user_id)
        conn.commit()


def set_password_hash(user_id: int, password_hash: str) -> None:
    """Replace one password and end every existing session for that account."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE users
            SET password_hash = %s,
                must_change_password = false,
                session_version = session_version + 1
            WHERE id = %s
            """,
            (password_hash, user_id),
        )
        _revoke_refresh_conn(conn, user_id)
        conn.commit()


def _revoke_refresh_conn(
    conn: psycopg.Connection[dict[str, Any]],
    user_id: int,
) -> None:
    """Revoke every live refresh token for one account on an open transaction."""

    conn.execute(
        """
        UPDATE refresh_tokens
        SET revoked_at = %s
        WHERE user_id = %s AND revoked_at IS NULL
        """,
        (datetime.now(UTC), user_id),
    )


def delete_user(user_id: int) -> None:
    """Remove an account and its refresh tokens."""

    with connect() as conn:
        conn.execute(
            "DELETE FROM refresh_tokens WHERE user_id = %s",
            (user_id,),
        )
        conn.execute("DELETE FROM users WHERE id = %s", (user_id,))
        conn.commit()


def recent_failures(ip: str) -> int:
    """Count failed logins for this address during the last minute."""

    cutoff = datetime.now(UTC) - timedelta(minutes=1)
    with connect() as conn:
        row = conn.execute(
            """
            SELECT count(*) AS n
            FROM login_attempts
            WHERE ip = %s AND succeeded = false AND attempted_at > %s
            """,
            (ip, cutoff),
        ).fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def record_attempt(ip: str, succeeded: bool) -> None:
    """Store one login attempt and drop rows older than a day."""

    cutoff = datetime.now(UTC) - timedelta(days=1)
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO login_attempts (ip, succeeded)
            VALUES (%s, %s)
            """,
            (ip, succeeded),
        )
        conn.execute(
            "DELETE FROM login_attempts WHERE attempted_at < %s",
            (cutoff,),
        )
        conn.commit()


def store_refresh(
    user_id: int,
    token_hash: str,
    expires_at: datetime,
    last_activity_at: datetime | None = None,
    created_at: datetime | None = None,
) -> int:
    """Persist a hashed refresh token and return its session id."""

    now = datetime.now(UTC)
    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO refresh_tokens (
                user_id, token_hash, expires_at, last_activity_at, created_at
            )
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                user_id,
                token_hash,
                expires_at,
                last_activity_at or now,
                created_at or now,
            ),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("refresh token insert did not return an id")
    return int(row["id"])


def take_refresh(token_hash: str) -> dict[str, Any] | None:
    """Revoke a refresh token and return it when it was still usable."""

    now = datetime.now(UTC)
    with connect() as conn:
        row = conn.execute(
            """
            UPDATE refresh_tokens
            SET revoked_at = %s
            WHERE token_hash = %s
              AND revoked_at IS NULL
              AND expires_at > %s
            RETURNING id, user_id, expires_at, last_activity_at, created_at
            """,
            (now, token_hash, now),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def get_session(session_id: int) -> dict[str, Any] | None:
    """Return one refresh session, including a revoked row."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, user_id, expires_at, revoked_at,
                   last_activity_at, created_at
            FROM refresh_tokens
            WHERE id = %s
            """,
            (session_id,),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def touch_session(session_id: int) -> bool:
    """Record activity on a live session. A revoked row is left unchanged."""

    now = datetime.now(UTC)
    with connect() as conn:
        row = conn.execute(
            """
            UPDATE refresh_tokens
            SET last_activity_at = %s
            WHERE id = %s AND revoked_at IS NULL AND expires_at > %s
            RETURNING id
            """,
            (now, session_id, now),
        ).fetchone()
        conn.commit()
    return row is not None


def revoke_session(session_id: int) -> None:
    """Revoke one refresh session. A missing row is ignored."""

    now = datetime.now(UTC)
    with connect() as conn:
        conn.execute(
            """
            UPDATE refresh_tokens
            SET revoked_at = %s
            WHERE id = %s AND revoked_at IS NULL
            """,
            (now, session_id),
        )
        conn.commit()


def set_idle_timeout(user_id: int, minutes: int) -> None:
    """Store the idle timeout chosen by this account."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE users
            SET idle_timeout_minutes = %s
            WHERE id = %s
            """,
            (minutes, user_id),
        )
        conn.commit()


def revoke_refresh(token_hash: str) -> None:
    """Mark one refresh token revoked. Missing rows are ignored."""

    now = datetime.now(UTC)
    with connect() as conn:
        conn.execute(
            """
            UPDATE refresh_tokens
            SET revoked_at = %s
            WHERE token_hash = %s AND revoked_at IS NULL
            """,
            (now, token_hash),
        )
        conn.commit()


def revoke_access(jti: str, expires_at: datetime) -> None:
    """Remember an access token until it would have expired anyway."""

    with connect() as conn:
        conn.execute(
            """
            INSERT INTO revoked_access (jti, expires_at)
            VALUES (%s, %s)
            ON CONFLICT (jti) DO NOTHING
            """,
            (jti, expires_at),
        )
        conn.execute(
            "DELETE FROM revoked_access WHERE expires_at < %s",
            (datetime.now(UTC),),
        )
        conn.commit()


def access_revoked(jti: str) -> bool:
    """Return whether this access token id has been logged out."""

    with connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM revoked_access WHERE jti = %s",
            (jti,),
        ).fetchone()
        conn.commit()
    return row is not None


def has_flag(name: str) -> bool:
    """Return whether a one-time startup marker is stored."""

    with connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM app_flags WHERE name = %s",
            (name,),
        ).fetchone()
        conn.commit()
    return row is not None


def set_flag(name: str) -> None:
    """Store a one-time startup marker. Repeating it is harmless."""

    with connect() as conn:
        conn.execute(
            """
            INSERT INTO app_flags (name)
            VALUES (%s)
            ON CONFLICT (name) DO NOTHING
            """,
            (name,),
        )
        conn.commit()


def require_password_change(username: str, password_hash: str) -> None:
    """Set one account's password and require a change at the next sign-in.

    Startup does not call this. An upgrade must not overwrite an existing
    administrator password.
    """

    with connect() as conn:
        conn.execute(
            """
            UPDATE users
            SET password_hash = %s, must_change_password = true
            WHERE username = %s
            """,
            (password_hash, username),
        )
        conn.commit()


def group_project_keys(user_id: int) -> set[str]:
    """Return project slugs and target keys this account may access.

    Slugs identify first-class projects. Target keys keep legacy scan matching
    and GitLab/registry filters working against concrete repo/image refs.
    """

    with connect() as conn:
        slug_rows = conn.execute(
            """
            SELECT DISTINCT pr.slug
            FROM group_projects AS gp
            JOIN group_members AS m ON m.group_id = gp.group_id
            JOIN projects AS pr ON pr.id = gp.project_id
            WHERE m.user_id = %s
            """,
            (user_id,),
        ).fetchall()
        target_rows = conn.execute(
            """
            SELECT DISTINCT t.target_key
            FROM group_projects AS gp
            JOIN group_members AS m ON m.group_id = gp.group_id
            JOIN project_targets AS t ON t.project_id = gp.project_id
            WHERE m.user_id = %s
            """,
            (user_id,),
        ).fetchall()
        conn.commit()
    keys = {str(row["slug"]) for row in slug_rows}
    keys.update(str(row["target_key"]) for row in target_rows)
    return keys


def user_project_slugs(user_id: int) -> set[str]:
    """Return only the project slugs this account can see via groups."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT pr.slug
            FROM group_projects AS gp
            JOIN group_members AS m ON m.group_id = gp.group_id
            JOIN projects AS pr ON pr.id = gp.project_id
            WHERE m.user_id = %s
            """,
            (user_id,),
        ).fetchall()
        conn.commit()
    return {str(row["slug"]) for row in rows}


def _group_ids_for(
    conn: psycopg.Connection[dict[str, Any]],
    user_id: int | None,
) -> list[int]:
    if user_id is None:
        rows = conn.execute(
            "SELECT id FROM project_groups ORDER BY name"
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT g.id
            FROM project_groups AS g
            JOIN group_members AS m ON m.group_id = g.id
            WHERE m.user_id = %s
            ORDER BY g.name
            """,
            (user_id,),
        ).fetchall()
    return [int(row["id"]) for row in rows]


def _load_group(
    conn: psycopg.Connection[dict[str, Any]],
    group_id: int,
) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT id, name, description, created_by, created_at
        FROM project_groups
        WHERE id = %s
        """,
        (group_id,),
    ).fetchone()
    if row is None:
        return None
    projects = conn.execute(
        """
        SELECT pr.id, pr.slug, pr.name, pr.description
        FROM group_projects AS gp
        JOIN projects AS pr ON pr.id = gp.project_id
        WHERE gp.group_id = %s
        ORDER BY pr.name
        """,
        (group_id,),
    ).fetchall()
    members = conn.execute(
        """
        SELECT u.id, u.username, u.role, m.lead
        FROM group_members AS m
        JOIN users AS u ON u.id = m.user_id
        WHERE m.group_id = %s
        ORDER BY u.username
        """,
        (group_id,),
    ).fetchall()
    events = conn.execute(
        """
        SELECT actor, action, detail, created_at
        FROM group_events
        WHERE group_id = %s
        ORDER BY id DESC
        LIMIT 8
        """,
        (group_id,),
    ).fetchall()
    loaded = dict(row)
    loaded["projects"] = [dict(item) for item in projects]
    loaded["members"] = [dict(item) for item in members]
    loaded["events"] = [dict(item) for item in events]
    return loaded


def list_groups(user_id: int | None) -> list[dict[str, Any]]:
    """Return every group, or only the groups one account belongs to."""

    with connect() as conn:
        groups = [
            loaded
            for group_id in _group_ids_for(conn, user_id)
            if (loaded := _load_group(conn, group_id)) is not None
        ]
        conn.commit()
    return groups


def get_group(group_id: int) -> dict[str, Any] | None:
    """Return one group with its projects, members, and recent events."""

    with connect() as conn:
        loaded = _load_group(conn, group_id)
        conn.commit()
    return loaded


def users_by_username(names: list[str]) -> list[dict[str, Any]]:
    """Return accounts whose usernames are in this list."""

    if not names:
        return []
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, username, role, disabled
            FROM users
            WHERE username = ANY(%s)
            """,
            (names,),
        ).fetchall()
        conn.commit()
    return [dict(row) for row in rows]


def insert_group(
    name: str,
    description: str,
    created_by: int,
    project_ids: list[int],
    members: list[tuple[int, bool]],
    actor: str,
    detail: str,
) -> int:
    """Create a group and return its id."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO project_groups (name, description, created_by)
            VALUES (%s, %s, %s)
            RETURNING id
            """,
            (name, description, created_by),
        ).fetchone()
        if row is None:
            raise RuntimeError("group insert did not return an id")
        group_id = int(row["id"])
        _write_group_children(conn, group_id, project_ids, members)
        _write_group_event(conn, group_id, actor, "created", detail)
        conn.commit()
    return group_id


def update_group(
    group_id: int,
    name: str,
    description: str,
    project_ids: list[int],
    members: list[tuple[int, bool]],
    actor: str,
    detail: str,
) -> None:
    """Replace a group's name, projects, and members."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE project_groups
            SET name = %s, description = %s
            WHERE id = %s
            """,
            (name, description, group_id),
        )
        conn.execute(
            "DELETE FROM group_projects WHERE group_id = %s",
            (group_id,),
        )
        conn.execute(
            "DELETE FROM group_members WHERE group_id = %s",
            (group_id,),
        )
        _write_group_children(conn, group_id, project_ids, members)
        _write_group_event(conn, group_id, actor, "updated", detail)
        conn.commit()


def delete_group(group_id: int) -> None:
    """Delete a group. Members, projects, and events go with it."""

    with connect() as conn:
        conn.execute(
            "DELETE FROM project_groups WHERE id = %s",
            (group_id,),
        )
        conn.commit()


def _write_group_children(
    conn: psycopg.Connection[dict[str, Any]],
    group_id: int,
    project_ids: list[int],
    members: list[tuple[int, bool]],
) -> None:
    for project_id in project_ids:
        conn.execute(
            """
            INSERT INTO group_projects (group_id, project_id)
            VALUES (%s, %s)
            ON CONFLICT DO NOTHING
            """,
            (group_id, int(project_id)),
        )
    for user_id, lead in members:
        conn.execute(
            """
            INSERT INTO group_members (group_id, user_id, lead)
            VALUES (%s, %s, %s)
            """,
            (group_id, user_id, lead),
        )


def _write_group_event(
    conn: psycopg.Connection[dict[str, Any]],
    group_id: int,
    actor: str,
    action: str,
    detail: str,
) -> None:
    conn.execute(
        """
        INSERT INTO group_events (group_id, actor, action, detail)
        VALUES (%s, %s, %s, %s)
        """,
        (group_id, actor, action, detail[:500]),
    )


def list_integrations() -> list[dict[str, Any]]:
    """Return saved connections without tokens or certificates."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, kind, name, base_url, username, secret, ca_cert,
                   secret <> '' AS has_secret,
                   ca_cert <> '' AS has_ca,
                   updated_at
            FROM integrations
            ORDER BY name
            """
        ).fetchall()
        conn.commit()
    out = []
    for row in rows:
        item = dict(row)
        item["secret_hint"] = secret_hint(str(item.pop("secret") or ""))
        item["ca_hint"] = certificate_hint(str(item.pop("ca_cert") or ""))
        item["updated_at"] = _stamp(item.get("updated_at"))
        out.append(item)
    return out


def integration_secrets() -> list[dict[str, Any]]:
    """Return connection secrets for the scanner. Callers must not log them."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, kind, base_url, username, secret, ca_cert
            FROM integrations
            """
        ).fetchall()
        conn.commit()
    return [dict(row) for row in rows]


def get_integration(integration_id: int) -> dict[str, Any] | None:
    """Return one connection, including its secret."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, kind, name, base_url, username, secret, ca_cert
            FROM integrations
            WHERE id = %s
            """,
            (integration_id,),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def count_integrations() -> int:
    """Return how many connections are saved."""

    with connect() as conn:
        row = conn.execute("SELECT count(*) AS n FROM integrations").fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def _ci_api_token_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "name": str(row["name"]),
        "prefix": str(row["prefix"]),
        "token_hash": str(row["token_hash"]),
        "created_by": row.get("created_by"),
        "created_at": _stamp(row.get("created_at")),
        "expires_at": row.get("expires_at"),
        "last_used_at": row.get("last_used_at"),
        "revoked_at": row.get("revoked_at"),
        "gitlab_path_prefix": str(row.get("gitlab_path_prefix") or ""),
    }


def insert_ci_api_token(
    *,
    name: str,
    prefix: str,
    token_hash: str,
    created_by: int | None,
    expires_at: datetime | None,
    gitlab_path_prefix: str = "",
) -> dict[str, Any]:
    """Insert one CI API token row (hash only) and return it."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO ci_api_tokens (
                name, prefix, token_hash, created_by, expires_at,
                gitlab_path_prefix
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, name, prefix, token_hash, created_by, created_at,
                      expires_at, last_used_at, revoked_at, gitlab_path_prefix
            """,
            (
                name,
                prefix,
                token_hash,
                created_by,
                expires_at,
                gitlab_path_prefix,
            ),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("ci api token insert did not return a row")
    return _ci_api_token_from_row(dict(row))


def list_ci_api_tokens() -> list[dict[str, Any]]:
    """Return all CI API tokens newest first (includes hash for server use)."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, name, prefix, token_hash, created_by, created_at,
                   expires_at, last_used_at, revoked_at, gitlab_path_prefix
            FROM ci_api_tokens
            ORDER BY id DESC
            """
        ).fetchall()
        conn.commit()
    return [_ci_api_token_from_row(dict(row)) for row in rows]


def get_ci_api_token_by_prefix(prefix: str) -> dict[str, Any] | None:
    """Return one token by display/lookup prefix, or None."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, name, prefix, token_hash, created_by, created_at,
                   expires_at, last_used_at, revoked_at, gitlab_path_prefix
            FROM ci_api_tokens
            WHERE prefix = %s
            """,
            (prefix,),
        ).fetchone()
        conn.commit()
    return _ci_api_token_from_row(dict(row)) if row else None


def revoke_ci_api_token(token_id: int) -> dict[str, Any] | None:
    """Set revoked_at if not already set; return the row or None."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE ci_api_tokens
            SET revoked_at = COALESCE(revoked_at, now())
            WHERE id = %s
            """,
            (token_id,),
        )
        row = conn.execute(
            """
            SELECT id, name, prefix, token_hash, created_by, created_at,
                   expires_at, last_used_at, revoked_at, gitlab_path_prefix
            FROM ci_api_tokens
            WHERE id = %s
            """,
            (token_id,),
        ).fetchone()
        conn.commit()
    return _ci_api_token_from_row(dict(row)) if row else None


def update_ci_api_token(
    token_id: int, *, name: str, expires_at: datetime | None
) -> dict[str, Any] | None:
    """Rename an active token or move its expiry. Return None when not active."""

    with connect() as conn:
        row = conn.execute(
            """
            UPDATE ci_api_tokens
            SET name = %s, expires_at = %s
            WHERE id = %s
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > now())
            RETURNING id, name, prefix, token_hash, created_by, created_at,
                      expires_at, last_used_at, revoked_at, gitlab_path_prefix
            """,
            (name, expires_at, token_id),
        ).fetchone()
        conn.commit()
    return _ci_api_token_from_row(dict(row)) if row else None


def delete_ci_api_token(token_id: int) -> dict[str, Any] | None:
    """Delete a revoked token row; return the deleted public fields or None.

    Active tokens are refused (caller should revoke first). Missing id → None.
    """

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, name, prefix, token_hash, created_by, created_at,
                   expires_at, last_used_at, revoked_at, gitlab_path_prefix
            FROM ci_api_tokens
            WHERE id = %s
            """,
            (token_id,),
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        parsed = _ci_api_token_from_row(dict(row))
        if not parsed.get("revoked_at"):
            conn.commit()
            raise ValueError("revoke the token before deleting it")
        conn.execute("DELETE FROM ci_api_tokens WHERE id = %s", (token_id,))
        conn.commit()
    return parsed


def touch_ci_api_token_last_used(token_id: int) -> None:
    """Update last_used_at at most about once per minute."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE ci_api_tokens
            SET last_used_at = now()
            WHERE id = %s
              AND (
                last_used_at IS NULL
                OR last_used_at < now() - interval '1 minute'
              )
            """,
            (token_id,),
        )
        conn.commit()


def count_usable_ci_api_tokens() -> int:
    """Count non-revoked tokens that are not past expires_at."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT count(*) AS n
            FROM ci_api_tokens
            WHERE revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > now())
            """
        ).fetchone()
        conn.commit()
    if row is None:
        return 0
    return int(row["n"])


def insert_integration(
    kind: str,
    name: str,
    base_url: str,
    username: str,
    secret: str,
    ca_cert: str,
) -> int:
    """Insert one connection and return its id."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO integrations (
                kind, name, base_url, username, secret, ca_cert
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (kind, name, base_url, username, secret, ca_cert),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("integration insert did not return an id")
    return int(row["id"])


def update_integration(
    integration_id: int,
    kind: str,
    name: str,
    base_url: str,
    username: str,
    secret: str | None,
    ca_cert: str | None,
) -> None:
    """Replace one connection. A null secret or certificate is left as saved."""

    with connect() as conn:
        current = conn.execute(
            "SELECT secret, ca_cert FROM integrations WHERE id = %s",
            (integration_id,),
        ).fetchone()
        if current is None:
            conn.commit()
            return
        conn.execute(
            """
            UPDATE integrations
            SET kind = %s, name = %s, base_url = %s, username = %s,
                secret = %s, ca_cert = %s, updated_at = now()
            WHERE id = %s
            """,
            (
                kind,
                name,
                base_url,
                username,
                current["secret"] if secret is None else secret,
                current["ca_cert"] if ca_cert is None else ca_cert,
                integration_id,
            ),
        )
        conn.commit()


def delete_integration(integration_id: int) -> None:
    """Delete one connection."""

    with connect() as conn:
        conn.execute(
            "DELETE FROM integrations WHERE id = %s",
            (integration_id,),
        )
        conn.commit()


def user_leads_a_group(user_id: int) -> bool:
    """Return whether this account leads at least one group."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT 1 AS found
            FROM group_members
            WHERE user_id = %s AND lead = true
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()
        conn.commit()
    return row is not None


def user_leads_project(user_id: int, project_key: str) -> bool:
    """Return whether this account leads a group that owns the project slug."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT 1 AS found
            FROM group_members AS m
            JOIN group_projects AS gp ON gp.group_id = m.group_id
            JOIN projects AS pr ON pr.id = gp.project_id
            WHERE m.user_id = %s AND m.lead = true AND pr.slug = %s
            LIMIT 1
            """,
            (user_id, project_key),
        ).fetchone()
        conn.commit()
    return row is not None


def user_leads_any_of_groups(user_id: int, group_ids: list[int]) -> bool:
    """Return whether the user leads at least one of the given groups."""

    if not group_ids:
        return False
    with connect() as conn:
        row = conn.execute(
            """
            SELECT 1 AS found
            FROM group_members
            WHERE user_id = %s AND lead = true AND group_id = ANY(%s)
            LIMIT 1
            """,
            (user_id, group_ids),
        ).fetchone()
        conn.commit()
    return row is not None


def _project_from_row(
    row: dict[str, Any],
    targets: list[dict[str, Any]],
    group_ids: list[int] | None = None,
    gitlab: dict[str, Any] | None = None,
) -> dict[str, Any]:
    item = {
        "id": int(row["id"]),
        "slug": str(row["slug"]),
        "name": str(row["name"]),
        "description": str(row.get("description") or ""),
        "created_by": row.get("created_by"),
        "created_at": _stamp(row.get("created_at")),
        "targets": [
            {
                "kind": str(item["kind"]),
                "target": str(item["target"]),
                "key": str(item["target_key"]),
            }
            for item in targets
        ],
        "group_ids": list(group_ids or []),
    }
    if gitlab:
        item["gitlab"] = gitlab
    return item


def _load_project(
    conn: psycopg.Connection[dict[str, Any]],
    project_id: int,
) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT id, slug, name, description, created_by, created_at
        FROM projects
        WHERE id = %s
        """,
        (project_id,),
    ).fetchone()
    if row is None:
        return None
    targets = conn.execute(
        """
        SELECT kind, target, target_key
        FROM project_targets
        WHERE project_id = %s
        ORDER BY kind, target
        """,
        (project_id,),
    ).fetchall()
    groups = conn.execute(
        """
        SELECT group_id
        FROM group_projects
        WHERE project_id = %s
        ORDER BY group_id
        """,
        (project_id,),
    ).fetchall()
    link = conn.execute(
        """
        SELECT gitlab_base_url, gitlab_project_id, gitlab_path, last_seen_at
        FROM project_gitlab_links
        WHERE project_id = %s
        """,
        (project_id,),
    ).fetchone()
    gitlab = None
    if link is not None:
        gitlab = {
            "base_url": str(link["gitlab_base_url"]),
            "project_id": int(link["gitlab_project_id"]),
            "path": str(link.get("gitlab_path") or ""),
            "last_seen_at": _stamp(link.get("last_seen_at")),
        }
    return _project_from_row(
        dict(row),
        [dict(item) for item in targets],
        [int(item["group_id"]) for item in groups],
        gitlab,
    )


def list_projects(user_id: int | None) -> list[dict[str, Any]]:
    """Return every project, or only those linked to the user's groups."""

    with connect() as conn:
        if user_id is None:
            rows = conn.execute(
                """
                SELECT id FROM projects ORDER BY name
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT DISTINCT pr.id
                FROM projects AS pr
                JOIN group_projects AS gp ON gp.project_id = pr.id
                JOIN group_members AS m ON m.group_id = gp.group_id
                WHERE m.user_id = %s
                ORDER BY pr.id
                """,
                (user_id,),
            ).fetchall()
        loaded = [
            project
            for row in rows
            if (project := _load_project(conn, int(row["id"]))) is not None
        ]
        loaded.sort(key=lambda item: str(item.get("name") or "").lower())
        conn.commit()
    return loaded


def get_project_by_slug(slug: str) -> dict[str, Any] | None:
    """Return one project by slug, or None."""

    with connect() as conn:
        row = conn.execute(
            "SELECT id FROM projects WHERE slug = %s",
            (slug,),
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        loaded = _load_project(conn, int(row["id"]))
        conn.commit()
    return loaded


def get_project_by_id(project_id: int) -> dict[str, Any] | None:
    """Return one project by id, or None."""

    with connect() as conn:
        loaded = _load_project(conn, project_id)
        conn.commit()
    return loaded


def projects_by_slugs(slugs: list[str]) -> list[dict[str, Any]]:
    """Return projects whose slugs are in the list."""

    if not slugs:
        return []
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id FROM projects WHERE slug = ANY(%s)
            """,
            (slugs,),
        ).fetchall()
        loaded = [
            project
            for row in rows
            if (project := _load_project(conn, int(row["id"]))) is not None
        ]
        conn.commit()
    return loaded


def insert_project(
    *,
    slug: str,
    name: str,
    description: str,
    created_by: int | None,
    targets: list[dict[str, str]],
    group_ids: list[int],
) -> dict[str, Any]:
    """Create a project with targets and group links."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO projects (slug, name, description, created_by)
            VALUES (%s, %s, %s, %s)
            RETURNING id
            """,
            (slug, name, description, created_by),
        ).fetchone()
        if row is None:
            raise RuntimeError("project insert did not return an id")
        project_id = int(row["id"])
        _write_project_children(conn, project_id, targets, group_ids)
        loaded = _load_project(conn, project_id)
        conn.commit()
    if loaded is None:
        raise RuntimeError("project insert could not be reloaded")
    return loaded


_CI_AUTO_GROUP_NAME = "CI auto projects"


def ensure_ci_auto_group_id(
    conn: psycopg.Connection[dict[str, Any]],
) -> int:
    """Return the id of the shared CI auto-projects group, creating it once."""

    row = conn.execute(
        "SELECT id FROM project_groups WHERE name = %s",
        (_CI_AUTO_GROUP_NAME,),
    ).fetchone()
    if row is not None:
        return int(row["id"])
    created = conn.execute(
        """
        INSERT INTO project_groups (name, description, created_by)
        VALUES (%s, %s, NULL)
        ON CONFLICT (name) DO NOTHING
        RETURNING id
        """,
        (
            _CI_AUTO_GROUP_NAME,
            "Projects auto-created from GitLab CI scans.",
        ),
    ).fetchone()
    if created is not None:
        return int(created["id"])
    again = conn.execute(
        "SELECT id FROM project_groups WHERE name = %s",
        (_CI_AUTO_GROUP_NAME,),
    ).fetchone()
    if again is None:
        raise RuntimeError("CI auto group could not be created")
    return int(again["id"])


def upsert_gitlab_linked_project(
    *,
    base_url: str,
    gitlab_project_id: int,
    gitlab_path: str,
    name: str,
    repo_url: str,
    slug: str,
    target_key: str,
) -> dict[str, Any]:
    """Race-safe create/update of a Console project bound to a GitLab id.

    Concurrent callers with the same (base_url, gitlab_project_id) share one
    project row. The project is always linked to the CI auto group.
    """

    from psycopg.errors import UniqueViolation

    description = "Auto-provisioned from GitLab CI."
    path = (gitlab_path or "")[:200]
    display = (name or path or slug)[:80]

    with connect() as conn:
        existing = conn.execute(
            """
            SELECT project_id
            FROM project_gitlab_links
            WHERE gitlab_base_url = %s AND gitlab_project_id = %s
            """,
            (base_url, int(gitlab_project_id)),
        ).fetchone()
        if existing is not None:
            project_id = int(existing["project_id"])
            _refresh_gitlab_linked_project(
                conn,
                project_id=project_id,
                name=display,
                path=path,
                repo_url=repo_url,
                target_key=target_key,
                base_url=base_url,
                gitlab_project_id=int(gitlab_project_id),
            )
            loaded = _load_project(conn, project_id)
            conn.commit()
            if loaded is None:
                raise RuntimeError("gitlab project refresh could not reload")
            return loaded

        group_id = ensure_ci_auto_group_id(conn)
        try:
            row = conn.execute(
                """
                INSERT INTO projects (slug, name, description, created_by)
                VALUES (%s, %s, %s, NULL)
                RETURNING id
                """,
                (slug, display, description),
            ).fetchone()
            if row is None:
                raise RuntimeError("gitlab project insert returned no id")
            project_id = int(row["id"])
            conn.execute(
                """
                INSERT INTO project_targets (
                    project_id, kind, target, target_key
                )
                VALUES (%s, 'repo', %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (project_id, repo_url, target_key),
            )
            conn.execute(
                """
                INSERT INTO group_projects (group_id, project_id)
                VALUES (%s, %s)
                ON CONFLICT DO NOTHING
                """,
                (group_id, project_id),
            )
            conn.execute(
                """
                INSERT INTO project_gitlab_links (
                    project_id, gitlab_base_url, gitlab_project_id,
                    gitlab_path, last_seen_at
                )
                VALUES (%s, %s, %s, %s, now())
                """,
                (project_id, base_url, int(gitlab_project_id), path),
            )
            loaded = _load_project(conn, project_id)
            conn.commit()
        except UniqueViolation:
            conn.rollback()
            raced = conn.execute(
                """
                SELECT project_id
                FROM project_gitlab_links
                WHERE gitlab_base_url = %s AND gitlab_project_id = %s
                """,
                (base_url, int(gitlab_project_id)),
            ).fetchone()
            if raced is None:
                # Likely a slug collision with a non-GitLab project.
                raise
            project_id = int(raced["project_id"])
            _refresh_gitlab_linked_project(
                conn,
                project_id=project_id,
                name=display,
                path=path,
                repo_url=repo_url,
                target_key=target_key,
                base_url=base_url,
                gitlab_project_id=int(gitlab_project_id),
            )
            loaded = _load_project(conn, project_id)
            conn.commit()
            if loaded is None:
                raise RuntimeError("gitlab project race reload failed")
            return loaded
    if loaded is None:
        raise RuntimeError("gitlab project insert could not be reloaded")
    return loaded


def _refresh_gitlab_linked_project(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    project_id: int,
    name: str,
    path: str,
    repo_url: str,
    target_key: str,
    base_url: str,
    gitlab_project_id: int,
) -> None:
    conn.execute(
        """
        UPDATE projects
        SET name = %s, description = %s
        WHERE id = %s
        """,
        (name, "Auto-provisioned from GitLab CI.", project_id),
    )
    conn.execute(
        """
        UPDATE project_gitlab_links
        SET gitlab_path = %s, last_seen_at = now()
        WHERE gitlab_base_url = %s AND gitlab_project_id = %s
        """,
        (path, base_url, gitlab_project_id),
    )
    conn.execute(
        """
        DELETE FROM project_targets
        WHERE project_id = %s AND kind = 'repo'
        """,
        (project_id,),
    )
    conn.execute(
        """
        INSERT INTO project_targets (project_id, kind, target, target_key)
        VALUES (%s, 'repo', %s, %s)
        ON CONFLICT DO NOTHING
        """,
        (project_id, repo_url, target_key),
    )
    group_id = ensure_ci_auto_group_id(conn)
    conn.execute(
        """
        INSERT INTO group_projects (group_id, project_id)
        VALUES (%s, %s)
        ON CONFLICT DO NOTHING
        """,
        (group_id, project_id),
    )


def update_project(
    project_id: int,
    *,
    slug: str,
    name: str,
    description: str,
    targets: list[dict[str, str]],
    group_ids: list[int],
) -> dict[str, Any] | None:
    """Replace a project's fields, targets, and group links."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE projects
            SET slug = %s, name = %s, description = %s
            WHERE id = %s
            """,
            (slug, name, description, project_id),
        )
        conn.execute(
            "DELETE FROM project_targets WHERE project_id = %s",
            (project_id,),
        )
        conn.execute(
            "DELETE FROM group_projects WHERE project_id = %s",
            (project_id,),
        )
        _write_project_children(conn, project_id, targets, group_ids)
        loaded = _load_project(conn, project_id)
        conn.commit()
    return loaded


def delete_project(project_id: int) -> None:
    """Delete a project. Group links and targets go with it."""

    with connect() as conn:
        conn.execute("DELETE FROM projects WHERE id = %s", (project_id,))
        conn.commit()


def _write_project_children(
    conn: psycopg.Connection[dict[str, Any]],
    project_id: int,
    targets: list[dict[str, str]],
    group_ids: list[int],
) -> None:
    for item in targets:
        conn.execute(
            """
            INSERT INTO project_targets (project_id, kind, target, target_key)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (
                project_id,
                item["kind"],
                item["target"],
                item["key"],
            ),
        )
    for group_id in group_ids:
        conn.execute(
            """
            INSERT INTO group_projects (group_id, project_id)
            VALUES (%s, %s)
            ON CONFLICT DO NOTHING
            """,
            (int(group_id), project_id),
        )


def project_match_keys(project: dict[str, Any]) -> set[str]:
    """Slug plus every target key that belongs to this project."""

    keys = {str(project.get("slug") or "")}
    for item in project.get("targets") or []:
        key = str(item.get("key") or "")
        if key:
            keys.add(key)
    return {key for key in keys if key}


_ACCEPTANCE_SELECT = """
    SELECT id, project_key, baseline_scan_id, current_scan_id,
           commit_sha, accepted_by, reason, remaining_keys,
           baseline_severity, current_severity,
           fixed_count, new_count, remaining_count,
           triage_snapshot, fingerprint, executed_at,
           created_at, revoked_at
    FROM risk_acceptances
"""


def _acceptance_from_row(row: dict[str, Any]) -> dict[str, Any]:
    remaining = row.get("remaining_keys") or []
    if isinstance(remaining, str):
        remaining = json.loads(remaining)
    baseline_severity = row.get("baseline_severity") or {}
    if isinstance(baseline_severity, str):
        baseline_severity = json.loads(baseline_severity)
    current_severity = row.get("current_severity") or {}
    if isinstance(current_severity, str):
        current_severity = json.loads(current_severity)
    snapshot = row.get("triage_snapshot") or {}
    if isinstance(snapshot, str):
        snapshot = json.loads(snapshot)
    return {
        "id": int(row["id"]),
        "project_key": str(row.get("project_key") or ""),
        "baseline_scan_id": str(row.get("baseline_scan_id") or ""),
        "current_scan_id": str(row.get("current_scan_id") or ""),
        "commit_sha": str(row.get("commit_sha") or ""),
        "accepted_by": str(row.get("accepted_by") or ""),
        "reason": str(row.get("reason") or ""),
        "remaining_keys": list(remaining),
        "baseline_severity": dict(baseline_severity),
        "current_severity": dict(current_severity),
        "fixed_count": int(row.get("fixed_count") or 0),
        "new_count": int(row.get("new_count") or 0),
        "remaining_count": int(row.get("remaining_count") or 0),
        "triage_snapshot": dict(snapshot) if isinstance(snapshot, dict) else {},
        "fingerprint": str(row.get("fingerprint") or ""),
        "executed_at": _stamp(row.get("executed_at")),
        "created_at": _stamp(row.get("created_at")),
        "revoked_at": _stamp(row.get("revoked_at")),
        "active": row.get("revoked_at") is None,
    }


def insert_risk_acceptance(
    *,
    project_key: str,
    baseline_scan_id: str,
    current_scan_id: str,
    commit_sha: str,
    accepted_by: str,
    accepted_by_user_id: int,
    reason: str,
    remaining_keys: list[str],
    baseline_severity: dict[str, int],
    current_severity: dict[str, int],
    fixed_count: int,
    new_count: int,
    remaining_count: int,
    triage_snapshot: dict[str, Any] | None = None,
    fingerprint: str = "",
) -> dict[str, Any]:
    """Store one risk acceptance and return it."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO risk_acceptances (
                project_key, baseline_scan_id, current_scan_id, commit_sha,
                accepted_by, accepted_by_user_id, reason, remaining_keys,
                baseline_severity, current_severity,
                fixed_count, new_count, remaining_count, triage_snapshot,
                fingerprint
            )
            VALUES (
                %s, %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s,
                %s, %s, %s, %s,
                %s
            )
            RETURNING id, project_key, baseline_scan_id, current_scan_id,
                      commit_sha, accepted_by, reason, remaining_keys,
                      baseline_severity, current_severity,
                      fixed_count, new_count, remaining_count,
                      triage_snapshot, fingerprint, executed_at,
                      created_at, revoked_at
            """,
            (
                project_key,
                baseline_scan_id,
                current_scan_id,
                commit_sha,
                accepted_by,
                accepted_by_user_id,
                reason,
                Jsonb(remaining_keys),
                Jsonb(baseline_severity),
                Jsonb(current_severity),
                fixed_count,
                new_count,
                remaining_count,
                Jsonb(triage_snapshot or {}),
                fingerprint,
            ),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("risk acceptance insert did not return a row")
    return _acceptance_from_row(dict(row))


def list_risk_acceptances(project_key: str, *, limit: int = 20) -> list[dict[str, Any]]:
    """Return recent acceptances for one project, newest first."""

    with connect() as conn:
        rows = conn.execute(
            _ACCEPTANCE_SELECT
            + """
            WHERE project_key = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (project_key, max(1, min(limit, 100))),
        ).fetchall()
        conn.commit()
    return [_acceptance_from_row(dict(row)) for row in rows]


def latest_active_acceptance(
    project_key: str, *, commit_sha: str = ""
) -> dict[str, Any] | None:
    """Return the newest non-revoked acceptance, optionally for one commit."""

    with connect() as conn:
        if commit_sha:
            row = conn.execute(
                _ACCEPTANCE_SELECT
                + """
                WHERE project_key = %s
                  AND revoked_at IS NULL
                  AND lower(commit_sha) = lower(%s)
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (project_key, commit_sha),
            ).fetchone()
        else:
            row = conn.execute(
                _ACCEPTANCE_SELECT
                + """
                WHERE project_key = %s AND revoked_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (project_key,),
            ).fetchone()
        conn.commit()
    return _acceptance_from_row(dict(row)) if row else None


def revoke_risk_acceptance(acceptance_id: int) -> None:
    """Mark one acceptance as revoked."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE risk_acceptances
            SET revoked_at = now()
            WHERE id = %s AND revoked_at IS NULL
            """,
            (acceptance_id,),
        )
        conn.commit()


def _disposition_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "project_key": str(row.get("project_key") or ""),
        "finding_key": str(row.get("finding_key") or ""),
        "status": str(row.get("status") or ""),
        "reason": str(row.get("reason") or ""),
        "assignee_user_id": (
            int(row["assignee_user_id"])
            if row.get("assignee_user_id") is not None
            else None
        ),
        "assignee_username": str(row.get("assignee_username") or ""),
        "updated_by": str(row.get("updated_by") or ""),
        "updated_by_user_id": (
            int(row["updated_by_user_id"])
            if row.get("updated_by_user_id") is not None
            else None
        ),
        "scan_id": str(row.get("scan_id") or ""),
        "created_at": _stamp(row.get("created_at")),
        "updated_at": _stamp(row.get("updated_at")),
        "notes": list(row.get("notes") or []),
    }


def _note_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "project_key": str(row.get("project_key") or ""),
        "finding_key": str(row.get("finding_key") or ""),
        "status": str(row.get("status") or ""),
        "reason": str(row.get("reason") or ""),
        "assignee_user_id": (
            int(row["assignee_user_id"])
            if row.get("assignee_user_id") is not None
            else None
        ),
        "assignee_username": str(row.get("assignee_username") or ""),
        "author_user_id": (
            int(row["author_user_id"])
            if row.get("author_user_id") is not None
            else None
        ),
        "author_username": str(row.get("author_username") or ""),
        "scan_id": str(row.get("scan_id") or ""),
        "created_at": _stamp(row.get("created_at")),
    }


def list_disposition_notes(
    project_key: str,
) -> dict[str, list[dict[str, Any]]]:
    """Return immutable disposition notes newest-first, keyed by finding_key."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT n.id, n.project_key, n.finding_key, n.status, n.reason,
                   n.assignee_user_id, n.author_user_id, n.author_username,
                   n.scan_id, n.created_at,
                   u.username AS assignee_username
            FROM finding_disposition_notes AS n
            LEFT JOIN users AS u ON u.id = n.assignee_user_id
            WHERE n.project_key = %s
            ORDER BY n.id DESC
            """,
            (project_key,),
        ).fetchall()
        conn.commit()
    notes: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        key = str(row["finding_key"])
        notes.setdefault(key, []).append(_note_from_row(dict(row)))
    return notes


def list_dispositions(project_key: str) -> dict[str, dict[str, Any]]:
    """Return dispositions for one project keyed by finding_key."""

    notes = list_disposition_notes(project_key)
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT d.id, d.project_key, d.finding_key, d.status, d.reason,
                   d.assignee_user_id, d.updated_by, d.updated_by_user_id,
                   d.scan_id, d.created_at, d.updated_at,
                   u.username AS assignee_username
            FROM finding_dispositions AS d
            LEFT JOIN users AS u ON u.id = d.assignee_user_id
            WHERE d.project_key = %s
            """,
            (project_key,),
        ).fetchall()
        conn.commit()
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        loaded = dict(row)
        key = str(loaded["finding_key"])
        loaded["notes"] = notes.get(key) or []
        result[key] = _disposition_from_row(loaded)
    return result


def _class_override_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "project_key": str(row.get("project_key") or ""),
        "finding_key": str(row.get("finding_key") or ""),
        "finding_class": str(row.get("finding_class") or ""),
        "reason": str(row.get("reason") or ""),
        "updated_by": str(row.get("updated_by") or ""),
        "updated_by_user_id": (
            int(row["updated_by_user_id"])
            if row.get("updated_by_user_id") is not None
            else None
        ),
        "scan_id": str(row.get("scan_id") or ""),
        "created_at": _stamp(row.get("created_at")),
        "updated_at": _stamp(row.get("updated_at")),
    }


def _class_override_event_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "project_key": str(row.get("project_key") or ""),
        "finding_key": str(row.get("finding_key") or ""),
        "previous_class": str(row.get("previous_class") or ""),
        "new_class": str(row.get("new_class") or ""),
        "reason": str(row.get("reason") or ""),
        "actor_user_id": (
            int(row["actor_user_id"]) if row.get("actor_user_id") is not None else None
        ),
        "actor_username": str(row.get("actor_username") or ""),
        "scan_id": str(row.get("scan_id") or ""),
        "created_at": _stamp(row.get("created_at")),
    }


def list_class_overrides(project_key: str) -> dict[str, dict[str, Any]]:
    """Return current finding_class overrides keyed by finding_key."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, project_key, finding_key, finding_class, reason,
                   updated_by, updated_by_user_id, scan_id, created_at, updated_at
            FROM finding_class_overrides
            WHERE project_key = %s
            """,
            (project_key,),
        ).fetchall()
        conn.commit()
    return {
        str(row["finding_key"]): _class_override_from_row(dict(row)) for row in rows
    }


def list_class_override_events(
    project_key: str,
    finding_keys: list[str] | None = None,
    *,
    limit_per_key: int = 20,
) -> dict[str, list[dict[str, Any]]]:
    """Return newest-first override events, optionally filtered to finding keys."""

    keys = [str(item) for item in (finding_keys or []) if item]
    with connect() as conn:
        if keys:
            rows = conn.execute(
                """
                SELECT id, project_key, finding_key, previous_class, new_class,
                       reason, actor_user_id, actor_username, scan_id, created_at
                FROM finding_class_override_events
                WHERE project_key = %s AND finding_key = ANY(%s)
                ORDER BY id DESC
                """,
                (project_key, keys),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, project_key, finding_key, previous_class, new_class,
                       reason, actor_user_id, actor_username, scan_id, created_at
                FROM finding_class_override_events
                WHERE project_key = %s
                ORDER BY id DESC
                LIMIT 200
                """,
                (project_key,),
            ).fetchall()
        conn.commit()
    result: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        key = str(row["finding_key"])
        bucket = result.setdefault(key, [])
        if len(bucket) >= limit_per_key:
            continue
        bucket.append(_class_override_event_from_row(dict(row)))
    return result


def _class_override_xact_lock(
    conn: psycopg.Connection[dict[str, Any]],
    project_key: str,
    finding_key: str,
) -> None:
    """Serialize concurrent override writes for one finding within this transaction."""

    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))",
        (project_key, finding_key),
    )


def _insert_audit_on_conn(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    actor_user_id: int | None,
    actor_username: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    detail: dict[str, Any] | None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_events (
            actor_user_id, actor_username, action, target_type, target_id,
            outcome, detail
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            actor_user_id,
            actor_username,
            action,
            target_type,
            target_id,
            outcome,
            Jsonb(detail or {}),
        ),
    )


def upsert_class_override(
    *,
    project_key: str,
    finding_key: str,
    finding_class: str,
    reason: str,
    updated_by: str,
    updated_by_user_id: int | None,
    scan_id: str,
    baseline_class: str = "",
    if_updated_at: str | None = None,
    audit_action: str = "finding_class.override",
    audit_detail: dict[str, Any] | None = None,
    origin: str = "",
) -> dict[str, Any]:
    """Insert or replace one class override, event, and audit in one transaction.

    ``previous_class`` comes from the locked DB row when present; otherwise from
    ``baseline_class`` (effective class when no override row exists yet).
    """

    from security_console.classify import ClassOverrideConflict

    with connect() as conn:
        _class_override_xact_lock(conn, project_key, finding_key)
        existing = conn.execute(
            """
            SELECT id, project_key, finding_key, finding_class, reason,
                   updated_by, updated_by_user_id, scan_id, created_at, updated_at
            FROM finding_class_overrides
            WHERE project_key = %s AND finding_key = %s
            FOR UPDATE
            """,
            (project_key, finding_key),
        ).fetchone()
        if existing is not None and if_updated_at:
            current_stamp = _stamp(existing.get("updated_at"))
            if current_stamp != if_updated_at:
                conn.rollback()
                raise ClassOverrideConflict("finding class override changed")
        previous_class = (
            str(existing.get("finding_class") or "")
            if existing is not None
            else str(baseline_class or "")
        )
        row = conn.execute(
            """
            INSERT INTO finding_class_overrides (
                project_key, finding_key, finding_class, reason,
                updated_by, updated_by_user_id, scan_id, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, now())
            ON CONFLICT (project_key, finding_key) DO UPDATE SET
                finding_class = EXCLUDED.finding_class,
                reason = EXCLUDED.reason,
                updated_by = EXCLUDED.updated_by,
                updated_by_user_id = EXCLUDED.updated_by_user_id,
                scan_id = EXCLUDED.scan_id,
                updated_at = now()
            RETURNING id, project_key, finding_key, finding_class, reason,
                      updated_by, updated_by_user_id, scan_id,
                      created_at, updated_at
            """,
            (
                project_key,
                finding_key,
                finding_class,
                reason,
                updated_by,
                updated_by_user_id,
                scan_id,
            ),
        ).fetchone()
        conn.execute(
            """
            INSERT INTO finding_class_override_events (
                project_key, finding_key, previous_class, new_class, reason,
                actor_user_id, actor_username, scan_id, origin
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                project_key,
                finding_key,
                previous_class,
                finding_class,
                reason,
                updated_by_user_id,
                updated_by,
                scan_id,
                origin,
            ),
        )
        detail = dict(audit_detail or {})
        detail.setdefault("previous_class", previous_class)
        detail.setdefault("finding_class", finding_class)
        _insert_audit_on_conn(
            conn,
            actor_user_id=updated_by_user_id,
            actor_username=updated_by,
            action=audit_action,
            target_type="finding",
            target_id=finding_key,
            outcome="success",
            detail=detail,
        )
        conn.commit()
    if row is None:
        raise RuntimeError("class override upsert did not return a row")
    return _class_override_from_row(dict(row))


def delete_class_override(
    *,
    project_key: str,
    finding_key: str,
    reason: str,
    actor_username: str,
    actor_user_id: int,
    scan_id: str,
    if_updated_at: str | None = None,
    audit_action: str = "finding_class.clear",
    audit_detail: dict[str, Any] | None = None,
) -> bool:
    """Remove one class override and append clear + audit events atomically.

    ``previous_class`` always comes from ``DELETE … RETURNING``, never from the client.
    """

    from security_console.classify import ClassOverrideConflict

    with connect() as conn:
        _class_override_xact_lock(conn, project_key, finding_key)
        existing = conn.execute(
            """
            SELECT finding_class, updated_at
            FROM finding_class_overrides
            WHERE project_key = %s AND finding_key = %s
            FOR UPDATE
            """,
            (project_key, finding_key),
        ).fetchone()
        if existing is None:
            conn.commit()
            return False
        if if_updated_at:
            current_stamp = _stamp(existing.get("updated_at"))
            if current_stamp != if_updated_at:
                conn.rollback()
                raise ClassOverrideConflict("finding class override changed")
        row = conn.execute(
            """
            DELETE FROM finding_class_overrides
            WHERE project_key = %s AND finding_key = %s
            RETURNING finding_class
            """,
            (project_key, finding_key),
        ).fetchone()
        if row is None:
            conn.commit()
            return False
        prior = str(row.get("finding_class") or "")
        conn.execute(
            """
            INSERT INTO finding_class_override_events (
                project_key, finding_key, previous_class, new_class, reason,
                actor_user_id, actor_username, scan_id
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                project_key,
                finding_key,
                prior,
                "",
                reason,
                actor_user_id,
                actor_username,
                scan_id,
            ),
        )
        detail = dict(audit_detail or {})
        detail.setdefault("previous_class", prior)
        _insert_audit_on_conn(
            conn,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            action=audit_action,
            target_type="finding",
            target_id=finding_key,
            outcome="success",
            detail=detail,
        )
        conn.commit()
    return True


def upsert_disposition(
    *,
    project_key: str,
    finding_key: str,
    status: str,
    reason: str,
    assignee_user_id: int | None,
    updated_by: str,
    updated_by_user_id: int,
    scan_id: str,
) -> dict[str, Any]:
    """Insert or replace one finding disposition and append an immutable note."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO finding_dispositions (
                project_key, finding_key, status, reason, assignee_user_id,
                updated_by, updated_by_user_id, scan_id, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now())
            ON CONFLICT (project_key, finding_key) DO UPDATE SET
                status = EXCLUDED.status,
                reason = EXCLUDED.reason,
                assignee_user_id = EXCLUDED.assignee_user_id,
                updated_by = EXCLUDED.updated_by,
                updated_by_user_id = EXCLUDED.updated_by_user_id,
                scan_id = EXCLUDED.scan_id,
                updated_at = now()
            RETURNING id, project_key, finding_key, status, reason,
                      assignee_user_id, updated_by, updated_by_user_id,
                      scan_id, created_at, updated_at
            """,
            (
                project_key,
                finding_key,
                status,
                reason,
                assignee_user_id,
                updated_by,
                updated_by_user_id,
                scan_id,
            ),
        ).fetchone()
        conn.execute(
            """
            INSERT INTO finding_disposition_notes (
                project_key, finding_key, status, reason, assignee_user_id,
                author_user_id, author_username, scan_id
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                project_key,
                finding_key,
                status,
                reason,
                assignee_user_id,
                updated_by_user_id,
                updated_by,
                scan_id,
            ),
        )
        username = ""
        if row is not None and row.get("assignee_user_id") is not None:
            user = conn.execute(
                "SELECT username FROM users WHERE id = %s",
                (int(row["assignee_user_id"]),),
            ).fetchone()
            if user is not None:
                username = str(user["username"] or "")
        note_rows = conn.execute(
            """
            SELECT n.id, n.project_key, n.finding_key, n.status, n.reason,
                   n.assignee_user_id, n.author_user_id, n.author_username,
                   n.scan_id, n.created_at,
                   u.username AS assignee_username
            FROM finding_disposition_notes AS n
            LEFT JOIN users AS u ON u.id = n.assignee_user_id
            WHERE n.project_key = %s AND n.finding_key = %s
            ORDER BY n.id DESC
            """,
            (project_key, finding_key),
        ).fetchall()
        conn.commit()
    if row is None:
        raise RuntimeError("disposition upsert did not return a row")
    loaded = dict(row)
    loaded["assignee_username"] = username
    loaded["notes"] = [_note_from_row(dict(item)) for item in note_rows]
    return _disposition_from_row(loaded)


def find_portal_user(email: str) -> dict[str, Any] | None:
    """Return the enabled user with this email, or with its name part."""

    text = str(email or "").strip().lower()
    if not text:
        return None
    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, username FROM users
            WHERE disabled = false
              AND (lower(email) = %s OR (email = '' AND lower(username) = %s))
            ORDER BY lower(email) = %s DESC, id
            LIMIT 1
            """,
            (text, text.split("@", 1)[0], text),
        ).fetchone()
        conn.commit()
    return dict(row) if row else None


def save_portal_decision(
    *,
    project_key: str,
    finding_keys: list[str],
    status: str,
    reason: str,
    assignee_user_id: int | None,
    author: str,
    author_user_id: int | None,
    scan_id: str,
    only_missing: bool = False,
) -> int:
    """Write one portal decision to many findings and return how many changed.

    An empty status adds a note: the finding keeps its status and reason, and
    one without a decision becomes needs_review. A finding that already has
    this decision is left alone, so the portal may send it again.
    """

    with connect() as conn:
        rows = conn.execute(
            """
            WITH saved AS (
                INSERT INTO finding_dispositions AS d (
                    project_key, finding_key, status, reason, assignee_user_id,
                    updated_by, updated_by_user_id, scan_id, updated_at
                )
                SELECT %(project)s, k.key, COALESCE(NULLIF(%(status)s, ''), 'needs_review'),
                       %(reason)s, %(assignee)s, %(author)s, %(author_id)s, %(scan)s, now()
                FROM (SELECT DISTINCT unnest(%(keys)s::text[]) AS key) AS k
                ON CONFLICT (project_key, finding_key) DO UPDATE SET
                    status = CASE WHEN %(status)s = '' THEN d.status ELSE EXCLUDED.status END,
                    reason = CASE WHEN %(status)s = '' THEN d.reason ELSE EXCLUDED.reason END,
                    assignee_user_id = CASE WHEN %(status)s = '' THEN d.assignee_user_id
                                            ELSE EXCLUDED.assignee_user_id END,
                    updated_by = EXCLUDED.updated_by,
                    updated_by_user_id = EXCLUDED.updated_by_user_id,
                    scan_id = EXCLUDED.scan_id,
                    updated_at = now()
                WHERE NOT %(only_missing)s AND (
                    %(status)s = '' OR d.status <> EXCLUDED.status OR d.reason <> EXCLUDED.reason
                    OR d.assignee_user_id IS DISTINCT FROM EXCLUDED.assignee_user_id)
                RETURNING d.finding_key, d.status, d.assignee_user_id
            )
            INSERT INTO finding_disposition_notes (
                project_key, finding_key, status, reason, assignee_user_id,
                author_user_id, author_username, scan_id, origin
            )
            SELECT %(project)s, finding_key, status, %(reason)s, assignee_user_id,
                   %(author_id)s, %(author)s, %(scan)s, 'portal'
            FROM saved
            RETURNING id
            """,
            {
                "project": project_key,
                "keys": finding_keys,
                "status": status,
                "reason": reason,
                "assignee": assignee_user_id,
                "author": author,
                "author_id": author_user_id,
                "scan": scan_id,
                "only_missing": only_missing,
            },
        ).fetchall()
        conn.commit()
    return len(rows)


def list_console_decisions(
    *, after_status: int, after_class: int, limit: int
) -> tuple[datetime, list[dict[str, Any]]]:
    """Return decisions people made here on GitLab projects, oldest of each kind first.

    Those the portal wrote are left out. The last seconds are too, because a
    row with a smaller id may still be on its way. The time is this database's,
    so a reader with another clock can correct for it.
    """

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM (
                (SELECT 'status' AS kind, n.id, n.project_key, n.finding_key,
                       n.status AS value, n.reason, n.author_username AS author,
                       COALESCE(u.username, '') AS assignee, n.scan_id, n.created_at,
                       l.gitlab_base_url, l.gitlab_project_id
                FROM finding_disposition_notes AS n
                JOIN projects AS p ON p.slug = n.project_key
                JOIN project_gitlab_links AS l ON l.project_id = p.id
                LEFT JOIN users AS u ON u.id = n.assignee_user_id
                WHERE n.id > %(status)s AND n.origin = ''
                  AND n.created_at < now() - interval '3 seconds'
                ORDER BY n.id LIMIT %(limit)s)
                UNION ALL
                (SELECT 'class', e.id, e.project_key, e.finding_key,
                       e.new_class, e.reason, e.actor_username,
                       '', e.scan_id, e.created_at,
                       l.gitlab_base_url, l.gitlab_project_id
                FROM finding_class_override_events AS e
                JOIN projects AS p ON p.slug = e.project_key
                JOIN project_gitlab_links AS l ON l.project_id = p.id
                WHERE e.id > %(class)s AND e.origin = ''
                  AND e.created_at < now() - interval '3 seconds'
                ORDER BY e.id LIMIT %(limit)s)
            ) AS made
            ORDER BY kind, id
            """,
            {"status": after_status, "class": after_class, "limit": limit},
        ).fetchall()
        now = conn.execute("SELECT now() AS now").fetchone()
        conn.commit()
    if now is None:
        raise RuntimeError("the database did not tell the time")
    return now["now"], [dict(row) for row in rows]


def list_project_assignees(project_key: str) -> list[dict[str, Any]]:
    """Return members of groups that own this project.

    Org admins who are not in one of those groups stay out of the
    assignee list. A triage writer can still assign a row to themselves
    when the project has no group yet.
    """

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT u.id, u.username, u.first_name, u.last_name, u.role
            FROM users AS u
            JOIN group_members AS m ON m.user_id = u.id
            JOIN group_projects AS gp ON gp.group_id = m.group_id
            JOIN projects AS pr ON pr.id = gp.project_id
            WHERE u.disabled = false
              AND pr.slug = %s
            ORDER BY u.username
            """,
            (project_key,),
        ).fetchall()
        conn.commit()
    return [
        {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "first_name": str(row.get("first_name") or ""),
            "last_name": str(row.get("last_name") or ""),
            "role": str(row.get("role") or ""),
        }
        for row in rows
    ]


def list_my_assignments(user_id: int) -> list[dict[str, Any]]:
    """Return open triage rows assigned to this user."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT d.id, d.project_key, d.finding_key, d.status, d.reason,
                   d.assignee_user_id, d.updated_by, d.updated_by_user_id,
                   d.scan_id, d.created_at, d.updated_at,
                   u.username AS assignee_username
            FROM finding_dispositions AS d
            LEFT JOIN users AS u ON u.id = d.assignee_user_id
            WHERE d.assignee_user_id = %s
              AND d.status IN (
                    'true_positive', 'needs_review', 'risk_proposed'
              )
            ORDER BY d.updated_at DESC
            LIMIT 100
            """,
            (user_id,),
        ).fetchall()
        conn.commit()
    return [_disposition_from_row(dict(row)) for row in rows]


def list_assignments_by(user_id: int) -> list[dict[str, Any]]:
    """Return open findings this user handed to someone else."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT d.id, d.project_key, d.finding_key, d.status, d.reason,
                   d.assignee_user_id, d.updated_by, d.updated_by_user_id,
                   d.scan_id, d.created_at, d.updated_at,
                   u.username AS assignee_username
            FROM finding_dispositions AS d
            JOIN users AS u ON u.id = d.assignee_user_id
            WHERE d.assignee_user_id <> %s
              AND d.status IN (
                    'true_positive', 'needs_review', 'risk_proposed'
              )
              AND EXISTS (
                    SELECT 1 FROM finding_disposition_notes AS n
                    WHERE n.project_key = d.project_key
                      AND n.finding_key = d.finding_key
                      AND n.author_user_id = %s
                      AND n.assignee_user_id = d.assignee_user_id
              )
            ORDER BY d.updated_at DESC
            LIMIT 100
            """,
            (user_id, user_id),
        ).fetchall()
        conn.commit()
    return [_disposition_from_row(dict(row)) for row in rows]


def recent_tool_results(limit: int = 300) -> list[dict[str, Any]]:
    """Return the tool rows of the newest finished scans, without findings."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT tools, tool_results, error, status, created_at, finished_at
            FROM scans
            WHERE status IN ('done', 'failed')
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (limit,),
        ).fetchall()
        conn.commit()
    return [dict(row) for row in rows]


def server_version() -> str:
    """Return the database version. Used to prove the database answers."""

    with connect() as conn:
        row = conn.execute("SHOW server_version").fetchone()
        conn.commit()
    return str(row["server_version"]) if row else ""


def user_in_project_groups(user_id: int, project_key: str) -> bool:
    """Return whether the user is a member of a group that owns the project."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT 1 AS found
            FROM projects AS pr
            JOIN group_projects AS gp ON gp.project_id = pr.id
            JOIN group_members AS m ON m.group_id = gp.group_id
            WHERE pr.slug = %s AND m.user_id = %s
            LIMIT 1
            """,
            (project_key, user_id),
        ).fetchone()
        conn.commit()
    return row is not None


# Operational console database name — never accept destructive test wipes here.
_LIVE_DB_NAMES = frozenset({"security_console_db"})


def connected_database_name() -> str:
    """Return the Postgres database name for the current connection settings."""

    settings = load_settings()
    if settings.database_url:
        from urllib.parse import urlparse

        path = urlparse(settings.database_url).path.lstrip("/")
        return path.split("?")[0].strip()
    return str(settings.app_name or "").strip()


def _reject_live_db_when_testing(target: str, *, via_url: bool) -> None:
    """Fail closed: test mode must never open the live console database."""

    if os.environ.get("CONSOLE_ALLOW_TEST_DB_WIPE", "").strip() != "1":
        return
    if via_url:
        from urllib.parse import urlparse

        name = urlparse(target).path.lstrip("/").split("?")[0].strip()
    else:
        name = str(target or "").strip()
    if not name or name in _LIVE_DB_NAMES:
        raise RuntimeError(
            "test mode refuses the live database "
            f"{name or '(unset/default)'!r}; set CONSOLE_DB_NAME="
            "security_console_test (or a disposable DATABASE_URL) explicitly"
        )


def _require_test_db_wipe() -> None:
    """Refuse destructive test wipes unless opted in against a disposable DB.

    Enforced by every ``reset_*_table`` helper before TRUNCATE.
    """

    if os.environ.get("CONSOLE_ALLOW_TEST_DB_WIPE", "").strip() != "1":
        raise RuntimeError(
            "refusing destructive database wipe; set CONSOLE_ALLOW_TEST_DB_WIPE=1 "
            "only against a disposable test database"
        )
    name = connected_database_name()
    if not name or name in _LIVE_DB_NAMES:
        raise RuntimeError(
            "refusing wipe of live database "
            f"{name or '(unknown)'!r}; point tests at "
            "CONSOLE_DB_NAME=security_console_test or a disposable DATABASE_URL"
        )


def reset_auth_tables() -> None:
    """Delete auth rows. Used by tests so each case starts empty."""

    _require_test_db_wipe()
    with connect() as conn:
        conn.execute(
            "TRUNCATE refresh_tokens, revoked_access, login_attempts, "
            "task_events, tasks, audit_events, ci_api_tokens, "
            "users, app_flags RESTART IDENTITY CASCADE"
        )
        conn.commit()


def reset_scan_table() -> None:
    """Delete scan rows. Used by queue tests."""

    _require_test_db_wipe()
    with connect() as conn:
        conn.execute("TRUNCATE scans")
        conn.commit()


def insert_audit_event(
    *,
    actor_user_id: int | None,
    actor_username: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    detail: dict[str, Any] | None = None,
) -> int:
    """Append one audit row. Never stores secrets in detail."""

    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO audit_events (
                actor_user_id, actor_username, action, target_type, target_id,
                outcome, detail
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                actor_user_id,
                actor_username,
                action,
                target_type,
                target_id,
                outcome,
                Jsonb(detail or {}),
            ),
        ).fetchone()
        conn.commit()
    if row is None:
        raise RuntimeError("audit insert failed")
    return int(row["id"])


def list_audit_events(*, limit: int = 100) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, actor_user_id, actor_username, action, target_type,
                   target_id, outcome, detail, created_at
            FROM audit_events
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (max(1, min(limit, 500)),),
        ).fetchall()
        conn.commit()
    out = []
    for row in rows:
        detail = row.get("detail") or {}
        if isinstance(detail, str):
            detail = json.loads(detail)
        out.append(
            {
                "id": int(row["id"]),
                "actor_user_id": row.get("actor_user_id"),
                "actor_username": str(row.get("actor_username") or ""),
                "action": str(row.get("action") or ""),
                "target_type": str(row.get("target_type") or ""),
                "target_id": str(row.get("target_id") or ""),
                "outcome": str(row.get("outcome") or ""),
                "detail": dict(detail) if isinstance(detail, dict) else {},
                "created_at": _stamp(row.get("created_at")),
            }
        )
    return out


def mark_risk_acceptance_executed(acceptance_id: int) -> None:
    with connect() as conn:
        conn.execute(
            """
            UPDATE risk_acceptances
            SET executed_at = now()
            WHERE id = %s AND executed_at IS NULL AND revoked_at IS NULL
            """,
            (acceptance_id,),
        )
        conn.commit()


_TASK_SELECT = """
    SELECT t.id, t.group_id, t.project_id, t.title, t.body, t.status,
           t.priority, t.due_date, t.creator_user_id, t.assignee_user_id,
           t.version, t.created_at, t.updated_at,
           pg.name AS group_name,
           p.slug AS project_slug, p.name AS project_name,
           cu.username AS creator_username,
           au.username AS assignee_username,
           (SELECT count(*) FROM task_events AS e
             WHERE e.task_id = t.id AND e.event = 'comment') AS comment_count
    FROM tasks AS t
    JOIN project_groups AS pg ON pg.id = t.group_id
    LEFT JOIN projects AS p ON p.id = t.project_id
    LEFT JOIN users AS cu ON cu.id = t.creator_user_id
    LEFT JOIN users AS au ON au.id = t.assignee_user_id
"""


def _task_row(conn: Any, task_id: int) -> dict[str, Any] | None:
    row = conn.execute(_TASK_SELECT + " WHERE t.id = %s", (task_id,)).fetchone()
    return _task_from_row(dict(row)) if row else None


def _task_event(
    conn: Any,
    task_id: int,
    actor_user_id: int,
    actor_username: str,
    event: str,
    detail: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO task_events (
            task_id, actor_user_id, actor_username, event, detail
        )
        VALUES (%s, %s, %s, %s, %s)
        """,
        (task_id, actor_user_id, actor_username, event, Jsonb(detail or {})),
    )


def insert_task(
    *,
    group_id: int,
    project_id: int | None,
    title: str,
    body: str,
    creator_user_id: int,
    assignee_user_id: int | None,
    priority: str = "normal",
    due_date: date | None = None,
    actor_username: str = "",
) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute(
            """
            INSERT INTO tasks (
                group_id, project_id, title, body, creator_user_id,
                assignee_user_id, priority, due_date
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                group_id,
                project_id,
                title,
                body,
                creator_user_id,
                assignee_user_id,
                priority,
                due_date,
            ),
        ).fetchone()
        if row is None:
            raise RuntimeError("task insert did not return an id")
        task_id = int(row["id"])
        _task_event(conn, task_id, creator_user_id, actor_username, "created")
        task = _task_row(conn, task_id)
        conn.commit()
    if task is None:
        raise RuntimeError("task insert did not return a row")
    return task


def get_task(task_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        task = _task_row(conn, task_id)
        conn.commit()
    return task


def list_tasks(group_ids: list[int] | None) -> list[dict[str, Any]]:
    """Return tasks of these groups, or of every group when None."""

    with connect() as conn:
        rows = conn.execute(
            _TASK_SELECT
            + """
            WHERE (%s::bigint[] IS NULL OR t.group_id = ANY(%s::bigint[]))
            ORDER BY t.updated_at DESC
            LIMIT 1000
            """,
            (group_ids, group_ids),
        ).fetchall()
        conn.commit()
    return [_task_from_row(dict(row)) for row in rows]


def list_tasks_for_group(group_id: int) -> list[dict[str, Any]]:
    return list_tasks([group_id])


def list_task_members(group_ids: list[int] | None) -> list[dict[str, Any]]:
    """Return active members of these groups, for the assignee list."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT m.group_id, m.lead, u.id, u.username,
                   u.first_name, u.last_name
            FROM group_members AS m
            JOIN users AS u ON u.id = m.user_id
            WHERE NOT u.disabled
              AND (%s::bigint[] IS NULL OR m.group_id = ANY(%s::bigint[]))
            ORDER BY u.username
            """,
            (group_ids, group_ids),
        ).fetchall()
        conn.commit()
    return [dict(row) for row in rows]


def update_task(
    task_id: int,
    *,
    version: int,
    changes: dict[str, Any],
    actor_user_id: int,
    actor_username: str,
    detail: dict[str, Any],
) -> dict[str, Any] | None:
    """Replace some fields. Return None when someone else saved first."""

    columns = ("title", "body", "priority", "due_date", "project_id", "assignee_user_id")
    names = [name for name in columns if name in changes]
    with connect() as conn:
        row = conn.execute(
            "UPDATE tasks SET "
            + "".join(f"{name} = %s, " for name in names)
            + "version = version + 1, updated_at = now() "
            "WHERE id = %s AND version = %s RETURNING id",
            (*[changes[name] for name in names], task_id, version),
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        _task_event(conn, task_id, actor_user_id, actor_username, "edited", detail)
        task = _task_row(conn, task_id)
        conn.commit()
    return task


def update_task_status(
    task_id: int,
    *,
    status: str,
    version: int,
    actor_user_id: int,
    actor_username: str,
    event: str,
    note: str = "",
) -> dict[str, Any] | None:
    detail = {"status": status}
    if note:
        detail["note"] = note
    with connect() as conn:
        row = conn.execute(
            """
            UPDATE tasks
            SET status = %s, version = version + 1, updated_at = now()
            WHERE id = %s AND version = %s
            RETURNING id
            """,
            (status, task_id, version),
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        _task_event(conn, task_id, actor_user_id, actor_username, event, detail)
        task = _task_row(conn, task_id)
        conn.commit()
    return task


def add_task_comment(
    task_id: int, *, actor_user_id: int, actor_username: str, text: str
) -> None:
    with connect() as conn:
        _task_event(
            conn, task_id, actor_user_id, actor_username, "comment", {"text": text}
        )
        conn.execute("UPDATE tasks SET updated_at = now() WHERE id = %s", (task_id,))
        conn.commit()


def list_task_events(task_id: int) -> list[dict[str, Any]]:
    """Return the latest history of one task, oldest first."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, actor_username, event, detail, created_at
            FROM task_events
            WHERE task_id = %s
            ORDER BY id DESC
            LIMIT 200
            """,
            (task_id,),
        ).fetchall()
        conn.commit()
    return [
        {
            "id": int(row["id"]),
            "actor": str(row["actor_username"] or ""),
            "event": str(row["event"]),
            "detail": row["detail"] if isinstance(row["detail"], dict) else {},
            "created_at": _stamp(row["created_at"]),
        }
        for row in reversed(rows)
    ]


def _task_from_row(row: dict[str, Any]) -> dict[str, Any]:
    due = row.get("due_date")
    return {
        "id": int(row["id"]),
        "group_id": int(row["group_id"]),
        "group_name": str(row.get("group_name") or ""),
        "project_id": int(row["project_id"]) if row.get("project_id") is not None else None,
        "project_slug": str(row.get("project_slug") or ""),
        "project_name": str(row.get("project_name") or ""),
        "title": str(row.get("title") or ""),
        "body": str(row.get("body") or ""),
        "status": str(row.get("status") or ""),
        "priority": str(row.get("priority") or "normal"),
        "due_date": due.isoformat() if due else "",
        "creator_user_id": int(row["creator_user_id"]),
        "creator_username": str(row.get("creator_username") or ""),
        "assignee_user_id": (
            int(row["assignee_user_id"])
            if row.get("assignee_user_id") is not None
            else None
        ),
        "assignee_username": str(row.get("assignee_username") or ""),
        "comment_count": int(row.get("comment_count") or 0),
        "version": int(row.get("version") or 1),
        "created_at": _stamp(row.get("created_at")),
        "updated_at": _stamp(row.get("updated_at")),
    }


def _schedule_from_row(
    row: dict[str, Any],
    *,
    project: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tools = row.get("tools") or []
    if isinstance(tools, str):
        try:
            tools = json.loads(tools)
        except json.JSONDecodeError:
            tools = []
    if not isinstance(tools, list):
        tools = []
    out: dict[str, Any] = {
        "id": int(row["id"]),
        "project_id": int(row["project_id"]),
        "enabled": bool(row.get("enabled")),
        "interval_days": int(row["interval_days"]),
        "tools": [str(item) for item in tools],
        "next_run_at": _stamp(row.get("next_run_at")),
        "last_enqueued_at": _stamp(row.get("last_enqueued_at")),
        "created_by": row.get("created_by"),
        "updated_by": row.get("updated_by"),
        "created_at": _stamp(row.get("created_at")),
        "updated_at": _stamp(row.get("updated_at")),
    }
    if project is not None:
        out["project_slug"] = str(project.get("slug") or "")
        out["project_name"] = str(project.get("name") or "")
        out["targets"] = list(project.get("targets") or [])
        out["target_count"] = len(out["targets"])
    return out


def list_project_schedules() -> list[dict[str, Any]]:
    """Return every schedule joined with project metadata."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT s.id, s.project_id, s.enabled, s.interval_days, s.tools,
                   s.next_run_at, s.last_enqueued_at, s.created_by, s.updated_by,
                   s.created_at, s.updated_at
            FROM project_scan_schedules AS s
            ORDER BY s.id
            """
        ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            project = _load_project(conn, int(row["project_id"]))
            if project is None:
                continue
            out.append(_schedule_from_row(dict(row), project=project))
        conn.commit()
    out.sort(key=lambda item: str(item.get("project_name") or "").lower())
    return out


def get_schedule_by_project_id(project_id: int) -> dict[str, Any] | None:
    """Return one schedule for a project id, or None."""

    with connect() as conn:
        row = conn.execute(
            """
            SELECT id, project_id, enabled, interval_days, tools,
                   next_run_at, last_enqueued_at, created_by, updated_by,
                   created_at, updated_at
            FROM project_scan_schedules
            WHERE project_id = %s
            """,
            (project_id,),
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        project = _load_project(conn, project_id)
        conn.commit()
    if project is None:
        return None
    return _schedule_from_row(dict(row), project=project)


def upsert_project_schedule(
    *,
    project_id: int,
    enabled: bool,
    interval_days: int,
    tools: list[str],
    user_id: int | None,
    reset_next_run: bool,
) -> dict[str, Any]:
    """Insert or update the schedule for one project."""

    with connect() as conn:
        existing = conn.execute(
            """
            SELECT id, interval_days, enabled
            FROM project_scan_schedules
            WHERE project_id = %s
            """,
            (project_id,),
        ).fetchone()
        if existing is None:
            row = conn.execute(
                """
                INSERT INTO project_scan_schedules (
                    project_id, enabled, interval_days, tools,
                    next_run_at, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, now(), %s, %s)
                RETURNING id, project_id, enabled, interval_days, tools,
                          next_run_at, last_enqueued_at, created_by, updated_by,
                          created_at, updated_at
                """,
                (
                    project_id,
                    enabled,
                    interval_days,
                    Jsonb(tools),
                    user_id,
                    user_id,
                ),
            ).fetchone()
        else:
            next_sql = "next_run_at"
            if reset_next_run:
                next_sql = "now()"
            row = conn.execute(
                f"""
                UPDATE project_scan_schedules
                SET enabled = %s,
                    interval_days = %s,
                    tools = %s,
                    updated_by = %s,
                    updated_at = now(),
                    next_run_at = {next_sql}
                WHERE project_id = %s
                RETURNING id, project_id, enabled, interval_days, tools,
                          next_run_at, last_enqueued_at, created_by, updated_by,
                          created_at, updated_at
                """,
                (
                    enabled,
                    interval_days,
                    Jsonb(tools),
                    user_id,
                    project_id,
                ),
            ).fetchone()
        project = _load_project(conn, project_id)
        conn.commit()
    if row is None or project is None:
        raise RuntimeError("schedule upsert failed")
    return _schedule_from_row(dict(row), project=project)


def delete_project_schedule(project_id: int) -> bool:
    """Delete the schedule for a project. Return whether a row was removed."""

    with connect() as conn:
        row = conn.execute(
            """
            DELETE FROM project_scan_schedules
            WHERE project_id = %s
            RETURNING id
            """,
            (project_id,),
        ).fetchone()
        conn.commit()
    return row is not None


def list_due_schedules(*, limit: int = 10) -> list[dict[str, Any]]:
    """Return enabled schedules whose next_run_at is due."""

    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, project_id, enabled, interval_days, tools,
                   next_run_at, last_enqueued_at, created_by, updated_by,
                   created_at, updated_at
            FROM project_scan_schedules
            WHERE enabled AND next_run_at <= now()
            ORDER BY next_run_at ASC
            FOR UPDATE SKIP LOCKED
            LIMIT %s
            """,
            (max(1, min(limit, 50)),),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            project = _load_project(conn, int(row["project_id"]))
            if project is None:
                continue
            out.append(_schedule_from_row(dict(row), project=project))
        conn.commit()
    return out


def bump_schedule_next_run(
    schedule_id: int,
    *,
    delay: timedelta,
    mark_enqueued: bool,
) -> None:
    """Move next_run_at forward by delay from now()."""

    with connect() as conn:
        if mark_enqueued:
            conn.execute(
                """
                UPDATE project_scan_schedules
                SET next_run_at = now() + %s,
                    last_enqueued_at = now(),
                    updated_at = now()
                WHERE id = %s
                """,
                (delay, schedule_id),
            )
        else:
            conn.execute(
                """
                UPDATE project_scan_schedules
                SET next_run_at = now() + %s,
                    updated_at = now()
                WHERE id = %s
                """,
                (delay, schedule_id),
            )
        conn.commit()


def touch_schedule_enqueued(schedule_id: int) -> None:
    """Record last_enqueued_at without changing next_run_at (manual run)."""

    with connect() as conn:
        conn.execute(
            """
            UPDATE project_scan_schedules
            SET last_enqueued_at = now(),
                updated_at = now()
            WHERE id = %s
            """,
            (schedule_id,),
        )
        conn.commit()


def reset_schedule_table() -> None:
    """Delete schedule rows. Used by tests."""

    _require_test_db_wipe()
    with connect() as conn:
        conn.execute("TRUNCATE project_scan_schedules RESTART IDENTITY CASCADE")
        conn.commit()
