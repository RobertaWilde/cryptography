# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

"""Reentrant migration support for salt storage fields.

When a salt strategy changes, the same salt may initially be present in both
the legacy and current fields.  The safe migration order is:

1. Copy the legacy salt into the current field without removing the legacy
   value.
2. Read the current field first and fall back to the legacy field.
3. Verify that the two values match.
4. Clear the legacy field and mark the record complete.

The SQLite adapter keeps a durable ledger with one row per record and the
three required facts: ``record_id``, ``salt_location``, and
``migration_state``.  Chunk transactions make progress durable and allow an
interrupted run to be resumed by calling :meth:`SaltMigrator.run` again.
"""

from __future__ import annotations

import enum
import os
import re
import sqlite3
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Union

SaltValue = Union[bytes, str]
RecordId = Union[int, str, bytes]
ProgressCallback = Callable[[str, int, int], None]

DEFAULT_RECORD_ID_FIELD = "id"
DEFAULT_LEGACY_SALT_FIELD = "legacy_salt"
DEFAULT_CURRENT_SALT_FIELD = "salt"
DEFAULT_STATE_TABLE = "salt_migration_state"
DEFAULT_BATCH_SIZE = 10_000

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")


class SaltMigrationError(Exception):
    """Base class for salt migration errors."""


class SaltNotFoundError(SaltMigrationError, LookupError):
    """Raised when neither salt field contains a value."""


class SaltRecordNotFoundError(SaltNotFoundError, KeyError):
    """Raised when a migration ledger or record does not exist."""


class SaltSchemaError(SaltMigrationError, ValueError):
    """Raised when the configured record table or columns are invalid."""


class InvalidStateTransition(SaltMigrationError, ValueError):
    """Raised when a record state transition is not allowed."""


class SaltLocation(str, enum.Enum):
    """Where a record's salt is currently stored."""

    LEGACY = "legacy"
    CURRENT = "current"
    BOTH = "both"
    MISSING = "missing"


class MigrationState(str, enum.Enum):
    """Per-record migration state.

    ``COPYING`` and ``CLEANING`` are checkpoint states.  If a process stops
    while one of them is present, the next run reconciles the record from its
    actual salt fields and continues.
    """

    PENDING = "pending"
    COPYING = "copying"
    COPIED = "copied"
    CLEANING = "cleaning"
    COMPLETE = "complete"
    MISSING = "missing"
    CONFLICT = "conflict"
    FAILED = "failed"


class MigrationStatus(str, enum.Enum):
    """Overall status of a migration ledger."""

    NOT_STARTED = "not_started"
    IN_PROGRESS = "in_progress"
    INTERRUPTED = "interrupted"
    COMPLETED = "completed"
    COMPLETED_WITH_SKIPS = "completed_with_skips"


_ALLOWED_TRANSITIONS: dict[MigrationState, frozenset[MigrationState]] = {
    MigrationState.PENDING: frozenset(
        {
            MigrationState.COPYING,
            MigrationState.COMPLETE,
            MigrationState.MISSING,
            MigrationState.CONFLICT,
            MigrationState.FAILED,
        }
    ),
    MigrationState.COPYING: frozenset(
        {
            MigrationState.COPIED,
            MigrationState.COMPLETE,
            MigrationState.MISSING,
            MigrationState.CONFLICT,
            MigrationState.FAILED,
        }
    ),
    MigrationState.COPIED: frozenset(
        {
            MigrationState.CLEANING,
            MigrationState.COMPLETE,
            MigrationState.CONFLICT,
            MigrationState.FAILED,
        }
    ),
    MigrationState.CLEANING: frozenset(
        {MigrationState.COMPLETE, MigrationState.FAILED}
    ),
    MigrationState.COMPLETE: frozenset(
        {MigrationState.COPYING, MigrationState.FAILED}
    ),
    MigrationState.MISSING: frozenset(
        {MigrationState.PENDING, MigrationState.COPYING}
    ),
    MigrationState.CONFLICT: frozenset(
        {MigrationState.PENDING, MigrationState.COPYING}
    ),
    MigrationState.FAILED: frozenset(
        {MigrationState.PENDING, MigrationState.COPYING}
    ),
}


def validate_identifier(name: str) -> str:
    """Validate a SQL identifier used in generated DDL or DML."""

    if not isinstance(name, str) or not _IDENTIFIER_RE.fullmatch(name):
        raise SaltSchemaError(f"invalid SQL identifier: {name!r}")
    return name


def quote_identifier(name: str) -> str:
    """Return a safely quoted SQL identifier."""

    validate_identifier(name)
    return f'"{name}"'


def validate_salt_value(value: SaltValue | None) -> SaltValue | None:
    """Normalize byte-like salt values without treating empty as missing."""

    if value is None:
        return None
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, (bytes, str)):
        return value
    raise TypeError("salt must be bytes, str, or None")


def salt_length(value: SaltValue | None) -> int:
    """Return the salt length; empty salts have length zero."""

    if value is None:
        return 0
    return len(value)


def locate_salt(
    current_salt: SaltValue | None,
    legacy_salt: SaltValue | None,
) -> SaltLocation:
    """Locate a salt using presence rather than non-empty truthiness."""

    has_current = current_salt is not None
    has_legacy = legacy_salt is not None
    if has_current and has_legacy:
        return SaltLocation.BOTH
    if has_current:
        return SaltLocation.CURRENT
    if has_legacy:
        return SaltLocation.LEGACY
    return SaltLocation.MISSING


def classify_salt_fields(
    current_salt: SaltValue | None,
    legacy_salt: SaltValue | None,
) -> tuple[SaltLocation, MigrationState]:
    """Classify the initial state of one record's salt fields."""

    location = locate_salt(current_salt, legacy_salt)
    if location is SaltLocation.MISSING:
        return location, MigrationState.MISSING
    if location is SaltLocation.CURRENT:
        return location, MigrationState.COMPLETE
    if location is SaltLocation.LEGACY:
        return location, MigrationState.PENDING
    if current_salt == legacy_salt:
        return location, MigrationState.PENDING
    return location, MigrationState.CONFLICT


def read_salt(
    current_salt: SaltValue | None,
    legacy_salt: SaltValue | None = None,
    *,
    record_id: RecordId | None = None,
) -> SaltValue:
    """Return the current salt with legacy-field fallback.

    An empty ``bytes`` or ``str`` value is a valid salt and is returned.
    ``None`` means that the corresponding field has no value.
    """

    if current_salt is not None:
        return current_salt
    if legacy_salt is not None:
        return legacy_salt
    if record_id is None:
        raise SaltNotFoundError("no salt stored in either salt field")
    raise SaltNotFoundError(f"no salt stored for record {record_id!r}")


def transition_state(
    current_state: MigrationState,
    new_state: MigrationState,
) -> MigrationState:
    """Validate and return a state-machine transition."""

    if new_state not in _ALLOWED_TRANSITIONS[current_state]:
        raise InvalidStateTransition(
            f"cannot transition from {current_state.value} "
            f"to {new_state.value}"
        )
    return new_state


@dataclass(frozen=True)
class SaltFieldMapping:
    """Names of the record identifier and salt storage fields."""

    record_id: str = DEFAULT_RECORD_ID_FIELD
    legacy_salt: str = DEFAULT_LEGACY_SALT_FIELD
    current_salt: str = DEFAULT_CURRENT_SALT_FIELD
    state_table: str = DEFAULT_STATE_TABLE

    def __post_init__(self) -> None:
        for name in (
            self.record_id,
            self.legacy_salt,
            self.current_salt,
            self.state_table,
        ):
            validate_identifier(name)

    @property
    def record_id_sql(self) -> str:
        return quote_identifier(self.record_id)

    @property
    def legacy_salt_sql(self) -> str:
        return quote_identifier(self.legacy_salt)

    @property
    def current_salt_sql(self) -> str:
        return quote_identifier(self.current_salt)

    @property
    def state_table_sql(self) -> str:
        return quote_identifier(self.state_table)


DEFAULT_FIELD_MAPPING = SaltFieldMapping()


@dataclass
class SaltMigrationEntry:
    """One row in the record/salt-location/migration-state ledger."""

    record_id: RecordId
    salt_location: SaltLocation = SaltLocation.MISSING
    migration_state: MigrationState = MigrationState.PENDING
    salt_length: int | None = None
    attempts: int = 0
    last_error: str | None = None
    created_at: str | None = None
    updated_at: str | None = None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> SaltMigrationEntry:
        return cls(
            record_id=row["record_id"],
            salt_location=SaltLocation(row["salt_location"]),
            migration_state=MigrationState(row["migration_state"]),
            salt_length=row["salt_length"],
            attempts=row["attempts"],
            last_error=row["last_error"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def transition(self, new_state: MigrationState) -> None:
        self.migration_state = transition_state(
            self.migration_state, new_state
        )


@dataclass(frozen=True)
class MigrationReport:
    """Summary counts and elapsed time for a migration phase or run."""

    total: int
    copied: int = 0
    cleaned: int = 0
    already_current: int = 0
    pending: int = 0
    missing: int = 0
    conflicts: int = 0
    failed: int = 0
    duration: float = 0.0

    @property
    def complete(self) -> bool:
        """True when no automatic state remains pending or failed."""

        return self.pending == 0 and self.failed == 0

    @property
    def clean(self) -> bool:
        """True when all salt-bearing records reached the current field."""

        return self.complete and self.conflicts == 0


def read_salt_from_mapping(
    record: Mapping[str, Any],
    *,
    fields: SaltFieldMapping = DEFAULT_FIELD_MAPPING,
) -> SaltValue:
    """Read a salt from a mapping using the configured field names."""

    raw_record_id = record.get(fields.record_id)
    record_id = None if raw_record_id is None else str(raw_record_id)
    return read_salt(
        validate_salt_value(record.get(fields.current_salt)),
        validate_salt_value(record.get(fields.legacy_salt)),
        record_id=record_id,
    )


def migrate_mapping(
    record: dict[str, Any],
    *,
    fields: SaltFieldMapping = DEFAULT_FIELD_MAPPING,
    cleanup: bool = True,
) -> MigrationState:
    """Migrate the salt fields of one mutable mapping in place.

    The function is the mapping/API-compatible counterpart of
    :class:`SaltMigrator`.  It copies before clearing and is safe to call
    repeatedly.
    """

    current_salt = validate_salt_value(record.get(fields.current_salt))
    legacy_salt = validate_salt_value(record.get(fields.legacy_salt))
    record_id = record.get(fields.record_id, "<unknown>")

    if current_salt is not None:
        if legacy_salt is None:
            return MigrationState.COMPLETE
        if current_salt != legacy_salt:
            return MigrationState.CONFLICT
        if cleanup:
            record[fields.legacy_salt] = None
            return MigrationState.COMPLETE
        return MigrationState.COPIED

    if legacy_salt is not None:
        record[fields.current_salt] = legacy_salt
        if cleanup:
            record[fields.legacy_salt] = None
            return MigrationState.COMPLETE
        return MigrationState.COPIED

    raise SaltNotFoundError(f"no salt stored for record {record_id!r}")


class SaltMigrator:
    """SQLite-backed salt-field migration with a durable state table."""

    def __init__(
        self,
        database: str | Path | sqlite3.Connection = ":memory:",
        *,
        table: str = "records",
        mapping: SaltFieldMapping | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        progress: ProgressCallback | None = None,
    ) -> None:
        self._mapping = mapping or DEFAULT_FIELD_MAPPING
        self._record_table = validate_identifier(table)
        if not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        self._batch_size = batch_size
        self._progress = progress
        self._owns_connection = False
        if isinstance(database, sqlite3.Connection):
            self._connection = database
        else:
            self._connection = sqlite3.connect(
                os.fspath(database), timeout=30.0
            )
            self._owns_connection = True
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self.initialize()

    def __enter__(self) -> SaltMigrator:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: Any | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_connection:
            self._connection.close()
            self._owns_connection = False

    @property
    def connection(self) -> sqlite3.Connection:
        return self._connection

    @property
    def mapping(self) -> SaltFieldMapping:
        return self._mapping

    @property
    def table(self) -> str:
        return self._record_table

    def initialize(self) -> None:
        """Create the migration ledger and validate the record table."""

        state_table = self._mapping.state_table_sql
        with self._connection:
            self._connection.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {state_table} (
                    record_id NOT NULL PRIMARY KEY,
                    salt_location TEXT NOT NULL CHECK (
                        salt_location IN ('legacy', 'current', 'both',
                                          'missing')
                    ),
                    migration_state TEXT NOT NULL CHECK (
                        migration_state IN (
                            'pending', 'copying', 'copied', 'cleaning',
                            'complete', 'missing', 'conflict', 'failed'
                        )
                    ),
                    salt_length INTEGER,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        self._validate_record_table()

    def _validate_record_table(self) -> None:
        table_sql = self._record_table_sql
        columns = self._connection.execute(
            f"PRAGMA table_info({table_sql})"
        ).fetchall()
        if not columns:
            raise SaltSchemaError(
                f"salt record table {self._record_table!r} does not exist"
            )
        column_names = {row["name"] for row in columns}
        missing = [
            name
            for name in (
                self._mapping.record_id,
                self._mapping.legacy_salt,
                self._mapping.current_salt,
            )
            if name not in column_names
        ]
        if missing:
            raise SaltSchemaError(
                f"salt record table {self._record_table!r} is missing "
                "columns: " + ", ".join(missing)
            )

    def prepare(self) -> int:
        """Create ledger rows for records that do not already have state."""

        mapping = self._mapping
        state_table = mapping.state_table_sql
        record_table = self._record_table_sql
        record_id = mapping.record_id_sql
        legacy = mapping.legacy_salt_sql
        current = mapping.current_salt_sql

        with self._connection:
            self._connection.execute(
                f"""
                INSERT OR IGNORE INTO {state_table} (
                    record_id, salt_location, migration_state,
                    salt_length, created_at, updated_at
                )
                SELECT
                    {record_id},
                    CASE
                        WHEN {current} IS NOT NULL
                             AND {legacy} IS NOT NULL THEN 'both'
                        WHEN {current} IS NOT NULL THEN 'current'
                        WHEN {legacy} IS NOT NULL THEN 'legacy'
                        ELSE 'missing'
                    END,
                    CASE
                        WHEN {current} IS NULL AND {legacy} IS NULL
                            THEN 'missing'
                        WHEN {current} IS NOT NULL
                             AND {legacy} IS NULL THEN 'complete'
                        ELSE 'pending'
                    END,
                    COALESCE(
                        length({current}), length({legacy}), 0
                    ),
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP
                FROM {record_table}
                """
            )
        return self._count_records()

    def read_salt(self, record_id: RecordId) -> SaltValue:
        mapping = self._mapping
        row = self._connection.execute(
            f"""
            SELECT {mapping.current_salt_sql} AS current_salt,
                   {mapping.legacy_salt_sql} AS legacy_salt
            FROM {self._record_table_sql}
            WHERE {mapping.record_id_sql} = ?
            """,
            (record_id,),
        ).fetchone()
        if row is None:
            raise SaltRecordNotFoundError(
                f"record {record_id!r} does not exist"
            )
        return read_salt(
            row["current_salt"],
            row["legacy_salt"],
            record_id=record_id,
        )

    def get_entry(self, record_id: RecordId) -> SaltMigrationEntry:
        row = self._connection.execute(
            f"""
            SELECT record_id, salt_location, migration_state, salt_length,
                   attempts, last_error, created_at, updated_at
            FROM {self._mapping.state_table_sql}
            WHERE record_id = ?
            """,
            (record_id,),
        ).fetchone()
        if row is None:
            raise SaltRecordNotFoundError(
                f"migration state for record {record_id!r} does not exist"
            )
        return SaltMigrationEntry.from_row(row)

    def status(self) -> MigrationStatus:
        counts = self._state_counts()
        if not counts:
            return MigrationStatus.NOT_STARTED
        if (
            MigrationState.COPYING in counts
            or MigrationState.CLEANING in counts
        ):
            return MigrationStatus.INTERRUPTED
        if any(
            state in counts
            for state in (
                MigrationState.PENDING,
                MigrationState.COPYING,
                MigrationState.COPIED,
                MigrationState.CLEANING,
                MigrationState.FAILED,
            )
        ):
            return MigrationStatus.IN_PROGRESS
        if (
            MigrationState.MISSING in counts
            or MigrationState.CONFLICT in counts
        ):
            return MigrationStatus.COMPLETED_WITH_SKIPS
        return MigrationStatus.COMPLETED

    def copy(
        self, *, progress: ProgressCallback | None = None
    ) -> MigrationReport:
        start = time.perf_counter()
        self.prepare()
        copied = self._copy_chunks(progress or self._progress)
        return self._build_report(start, copied=copied)

    def cleanup(
        self, *, progress: ProgressCallback | None = None
    ) -> MigrationReport:
        start = time.perf_counter()
        self.prepare()
        cleaned = self._cleanup_chunks(progress or self._progress)
        return self._build_report(start, cleaned=cleaned)

    def run(
        self,
        *,
        cleanup: bool = True,
        progress: ProgressCallback | None = None,
    ) -> MigrationReport:
        start = time.perf_counter()
        callback = progress or self._progress
        already_current = self._count_already_current()
        self.prepare()
        copied = self._copy_chunks(callback)
        cleaned = self._cleanup_chunks(callback) if cleanup else 0
        return self._build_report(
            start,
            copied=copied,
            cleaned=cleaned,
            already_current=already_current,
        )

    def migrate(
        self,
        *,
        cleanup: bool = True,
        progress: ProgressCallback | None = None,
    ) -> MigrationReport:
        """Alias for :meth:`run`."""

        return self.run(cleanup=cleanup, progress=progress)

    @property
    def _record_table_sql(self) -> str:
        return quote_identifier(self._record_table)

    def _count_records(self) -> int:
        return int(
            self._connection.execute(
                f"SELECT COUNT(*) FROM {self._record_table_sql}"
            ).fetchone()[0]
        )

    def _count_already_current(self) -> int:
        mapping = self._mapping
        return int(
            self._connection.execute(
                f"""
                SELECT COUNT(*) FROM {self._record_table_sql}
                WHERE {mapping.current_salt_sql} IS NOT NULL
                  AND {mapping.legacy_salt_sql} IS NULL
                """
            ).fetchone()[0]
        )

    def _max_ledger_rowid(self) -> int:
        value = self._connection.execute(
            f"SELECT MAX(rowid) FROM {self._mapping.state_table_sql}"
        ).fetchone()[0]
        return int(value or 0)

    def _state_counts(self) -> dict[MigrationState, int]:
        rows = self._connection.execute(
            f"""
            SELECT migration_state, COUNT(*) AS count
            FROM {self._mapping.state_table_sql}
            GROUP BY migration_state
            """
        ).fetchall()
        return {
            MigrationState(row["migration_state"]): int(row["count"])
            for row in rows
        }

    def _copy_chunks(self, progress: ProgressCallback | None) -> int:
        if progress is None:
            return self._copy_all()
        return self._copy_in_chunks(progress)

    def _copy_all(self) -> int:
        connection = self._connection
        mapping = self._mapping
        state_table = mapping.state_table_sql
        record_table = self._record_table_sql
        record_id = mapping.record_id_sql
        legacy = mapping.legacy_salt_sql
        current = mapping.current_salt_sql

        with connection:
            connection.execute(
                f"""
                UPDATE {state_table}
                SET migration_state = 'copying',
                    attempts = attempts + 1,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state IN (
                    'pending', 'copying', 'failed', 'missing'
                )
                """
            )
            cursor = connection.execute(
                f"""
                UPDATE {record_table}
                SET {current} = {legacy}
                WHERE {current} IS NULL
                  AND {legacy} IS NOT NULL
                  AND {record_id} IN (
                      SELECT record_id FROM {state_table}
                      WHERE migration_state = 'copying'
                  )
                """
            )
            copied = int(cursor.rowcount)

            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'both',
                    migration_state = 'copied',
                    last_error = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'copying'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NOT NULL
                        AND b.{current} = b.{legacy}
                  )
                """
            )
            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'both',
                    migration_state = 'conflict',
                    last_error = 'current and legacy salts differ',
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'copying'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NOT NULL
                        AND b.{current} <> b.{legacy}
                  )
                """
            )
            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'current',
                    migration_state = 'complete',
                    last_error = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'copying'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NULL
                  )
                """
            )
            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'missing',
                    migration_state = 'missing',
                    last_error = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'copying'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NULL
                        AND b.{legacy} IS NULL
                  )
                """
            )
        return copied

    def _copy_in_chunks(self, progress: ProgressCallback) -> int:
        copied = 0
        lower_rowid = 0
        batch_number = 0
        max_rowid = self._max_ledger_rowid()
        while lower_rowid < max_rowid:
            upper_rowid = min(lower_rowid + self._batch_size, max_rowid)
            batch_number += 1
            try:
                with self._connection:
                    copied += self._copy_chunk(lower_rowid + 1, upper_rowid)
            except Exception as exc:
                self._mark_chunk_failed(lower_rowid + 1, upper_rowid, exc)
                raise
            if progress is not None:
                progress("copy", batch_number, upper_rowid - lower_rowid)
            lower_rowid = upper_rowid
        return copied

    def _copy_chunk(self, lower_rowid: int, upper_rowid: int) -> int:
        connection = self._connection
        mapping = self._mapping
        state_table = mapping.state_table_sql
        record_table = self._record_table_sql
        record_id = mapping.record_id_sql
        legacy = mapping.legacy_salt_sql
        current = mapping.current_salt_sql
        rowid_range = (lower_rowid, upper_rowid)

        connection.execute(
            f"""
            UPDATE {state_table}
            SET migration_state = 'copying',
                attempts = attempts + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state IN (
                  'pending', 'copying', 'failed', 'missing'
              )
            """,
            rowid_range,
        )
        cursor = connection.execute(
            f"""
            UPDATE {record_table}
            SET {current} = {legacy}
            WHERE {current} IS NULL
              AND {legacy} IS NOT NULL
              AND {record_id} IN (
                  SELECT record_id FROM {state_table}
                  WHERE rowid BETWEEN ? AND ?
                    AND migration_state = 'copying'
              )
            """,
            rowid_range,
        )
        copied = int(cursor.rowcount)

        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'both',
                migration_state = 'copied',
                last_error = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'copying'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NOT NULL
                    AND b.{current} = b.{legacy}
              )
            """,
            rowid_range,
        )
        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'both',
                migration_state = 'conflict',
                last_error = 'current and legacy salts differ',
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'copying'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NOT NULL
                    AND b.{current} <> b.{legacy}
              )
            """,
            rowid_range,
        )
        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'current',
                migration_state = 'complete',
                last_error = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'copying'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NULL
              )
            """,
            rowid_range,
        )
        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'missing',
                migration_state = 'missing',
                last_error = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'copying'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NULL
                    AND b.{legacy} IS NULL
              )
            """,
            rowid_range,
        )
        return copied

    def _cleanup_chunks(self, progress: ProgressCallback | None) -> int:
        if progress is None:
            return self._cleanup_all()
        return self._cleanup_in_chunks(progress)

    def _cleanup_all(self) -> int:
        connection = self._connection
        mapping = self._mapping
        state_table = mapping.state_table_sql
        record_table = self._record_table_sql
        record_id = mapping.record_id_sql
        legacy = mapping.legacy_salt_sql
        current = mapping.current_salt_sql

        with connection:
            connection.execute(
                f"""
                UPDATE {state_table}
                SET migration_state = 'cleaning',
                    attempts = attempts + 1,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state IN ('copied', 'cleaning')
                """
            )
            cursor = connection.execute(
                f"""
                UPDATE {record_table}
                SET {legacy} = NULL
                WHERE {current} IS NOT NULL
                  AND {legacy} IS NOT NULL
                  AND {current} = {legacy}
                  AND {record_id} IN (
                      SELECT record_id FROM {state_table}
                      WHERE migration_state = 'cleaning'
                  )
                """
            )
            cleaned = int(cursor.rowcount)

            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'current',
                    migration_state = 'complete',
                    last_error = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'cleaning'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NULL
                  )
                """
            )
            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'both',
                    migration_state = 'conflict',
                    last_error = 'current and legacy salts differ',
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'cleaning'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NOT NULL
                        AND b.{current} <> b.{legacy}
                  )
                """
            )
            connection.execute(
                f"""
                UPDATE {state_table}
                SET salt_location = 'both',
                    migration_state = 'copied',
                    updated_at = CURRENT_TIMESTAMP
                WHERE migration_state = 'cleaning'
                  AND EXISTS (
                      SELECT 1 FROM {record_table} b
                      WHERE b.{record_id} = {state_table}.record_id
                        AND b.{current} IS NOT NULL
                        AND b.{legacy} IS NOT NULL
                        AND b.{current} = b.{legacy}
                  )
                """
            )
        return cleaned

    def _cleanup_in_chunks(self, progress: ProgressCallback) -> int:
        cleaned = 0
        lower_rowid = 0
        batch_number = 0
        max_rowid = self._max_ledger_rowid()
        while lower_rowid < max_rowid:
            upper_rowid = min(lower_rowid + self._batch_size, max_rowid)
            batch_number += 1
            try:
                with self._connection:
                    cleaned += self._cleanup_chunk(
                        lower_rowid + 1, upper_rowid
                    )
            except Exception as exc:
                self._mark_chunk_failed(lower_rowid + 1, upper_rowid, exc)
                raise
            if progress is not None:
                progress("cleanup", batch_number, upper_rowid - lower_rowid)
            lower_rowid = upper_rowid
        return cleaned

    def _cleanup_chunk(self, lower_rowid: int, upper_rowid: int) -> int:
        connection = self._connection
        mapping = self._mapping
        state_table = mapping.state_table_sql
        record_table = self._record_table_sql
        record_id = mapping.record_id_sql
        legacy = mapping.legacy_salt_sql
        current = mapping.current_salt_sql
        rowid_range = (lower_rowid, upper_rowid)

        connection.execute(
            f"""
            UPDATE {state_table}
            SET migration_state = 'cleaning',
                attempts = attempts + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state IN ('copied', 'cleaning')
            """,
            rowid_range,
        )
        cursor = connection.execute(
            f"""
            UPDATE {record_table}
            SET {legacy} = NULL
            WHERE {current} IS NOT NULL
              AND {legacy} IS NOT NULL
              AND {current} = {legacy}
              AND {record_id} IN (
                  SELECT record_id FROM {state_table}
                  WHERE rowid BETWEEN ? AND ?
                    AND migration_state = 'cleaning'
              )
            """,
            rowid_range,
        )
        cleaned = int(cursor.rowcount)

        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'current',
                migration_state = 'complete',
                last_error = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'cleaning'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NULL
              )
            """,
            rowid_range,
        )
        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'both',
                migration_state = 'conflict',
                last_error = 'current and legacy salts differ',
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'cleaning'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NOT NULL
                    AND b.{current} <> b.{legacy}
              )
            """,
            rowid_range,
        )
        connection.execute(
            f"""
            UPDATE {state_table}
            SET salt_location = 'both',
                migration_state = 'copied',
                updated_at = CURRENT_TIMESTAMP
            WHERE rowid BETWEEN ? AND ?
              AND migration_state = 'cleaning'
              AND EXISTS (
                  SELECT 1 FROM {record_table} b
                  WHERE b.{record_id} = {state_table}.record_id
                    AND b.{current} IS NOT NULL
                    AND b.{legacy} IS NOT NULL
                    AND b.{current} = b.{legacy}
              )
            """,
            rowid_range,
        )
        return cleaned

    def _mark_chunk_failed(
        self,
        lower_rowid: int,
        upper_rowid: int,
        exc: BaseException,
    ) -> None:
        try:
            with self._connection:
                self._connection.execute(
                    f"""
                    UPDATE {self._mapping.state_table_sql}
                    SET migration_state = 'failed',
                        last_error = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE rowid BETWEEN ? AND ?
                      AND migration_state IN (
                          'pending', 'copying', 'copied', 'cleaning'
                      )
                    """,
                    (str(exc)[:1000], lower_rowid, upper_rowid),
                )
        except sqlite3.Error:
            pass

    def _build_report(
        self,
        start: float,
        *,
        copied: int = 0,
        cleaned: int = 0,
        already_current: int = 0,
    ) -> MigrationReport:
        row = self._connection.execute(
            f"""
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN migration_state IN (
                    'pending', 'copying', 'copied', 'cleaning', 'failed'
                ) THEN 1 ELSE 0 END), 0) AS pending,
                COALESCE(SUM(CASE WHEN migration_state = 'missing'
                    THEN 1 ELSE 0 END), 0) AS missing,
                COALESCE(SUM(CASE WHEN migration_state = 'conflict'
                    THEN 1 ELSE 0 END), 0) AS conflicts,
                COALESCE(SUM(CASE WHEN migration_state = 'failed'
                    THEN 1 ELSE 0 END), 0) AS failed
            FROM {self._mapping.state_table_sql}
            """
        ).fetchone()
        assert row is not None
        return MigrationReport(
            total=int(row["total"]),
            copied=copied,
            cleaned=cleaned,
            already_current=already_current,
            pending=int(row["pending"]),
            missing=int(row["missing"]),
            conflicts=int(row["conflicts"]),
            failed=int(row["failed"]),
            duration=time.perf_counter() - start,
        )


def migrate_sqlite_salt_fields(
    database: str | Path | sqlite3.Connection = ":memory:",
    *,
    table: str = "records",
    mapping: SaltFieldMapping | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    progress: ProgressCallback | None = None,
    cleanup: bool = True,
) -> MigrationReport:
    """Run a complete SQLite salt migration using the common record table."""

    field_mapping = mapping or SaltFieldMapping()
    migrator = SaltMigrator(
        database,
        table=table,
        mapping=field_mapping,
        batch_size=batch_size,
        progress=progress,
    )
    try:
        return migrator.run(cleanup=cleanup)
    finally:
        migrator.close()


__all__ = [
    "DEFAULT_BATCH_SIZE",
    "DEFAULT_CURRENT_SALT_FIELD",
    "DEFAULT_FIELD_MAPPING",
    "DEFAULT_LEGACY_SALT_FIELD",
    "DEFAULT_RECORD_ID_FIELD",
    "DEFAULT_STATE_TABLE",
    "InvalidStateTransition",
    "MigrationReport",
    "MigrationState",
    "MigrationStatus",
    "SaltFieldMapping",
    "SaltLocation",
    "SaltMigrationEntry",
    "SaltMigrationError",
    "SaltMigrator",
    "SaltNotFoundError",
    "SaltRecordNotFoundError",
    "SaltSchemaError",
    "migrate_mapping",
    "migrate_sqlite_salt_fields",
    "read_salt",
    "read_salt_from_mapping",
    "transition_state",
]
