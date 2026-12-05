# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from cryptography.salt_migration import (
    InvalidStateTransition,
    MigrationState,
    MigrationStatus,
    SaltFieldMapping,
    SaltLocation,
    SaltMigrationEntry,
    SaltMigrator,
    SaltNotFoundError,
    SaltSchemaError,
    SaltValue,
    migrate_mapping,
    migrate_sqlite_salt_fields,
    read_salt,
)


def make_mapping() -> SaltFieldMapping:
    return SaltFieldMapping(
        record_id="id",
        legacy_salt="legacy_salt",
        current_salt="salt",
        state_table="salt_migration_state",
    )


def insert_records(
    connection: sqlite3.Connection,
    records: list[tuple[int, SaltValue | None, SaltValue | None]],
) -> None:
    connection.executemany(
        "INSERT INTO records (id, salt, legacy_salt) VALUES (?, ?, ?)",
        records,
    )
    connection.commit()


@pytest.fixture
def connection() -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE records ("
        "id INTEGER PRIMARY KEY, salt BLOB, legacy_salt BLOB)"
    )
    yield connection
    connection.close()


@pytest.fixture
def mapping() -> SaltFieldMapping:
    return make_mapping()


@pytest.fixture
def migrator(
    connection: sqlite3.Connection,
    mapping: SaltFieldMapping,
) -> SaltMigrator:
    return SaltMigrator(connection, mapping=mapping)


def test_ledger_table_has_record_location_and_state(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
) -> None:
    migrator.prepare()

    columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(salt_migration_state)"
        )
    }
    assert {
        "record_id",
        "salt_location",
        "migration_state",
    } <= columns

    schema = connection.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type = 'table' AND name = 'salt_migration_state'"
    ).fetchone()[0]
    assert "record_id NOT NULL PRIMARY KEY" in schema
    assert "salt_location TEXT NOT NULL CHECK" in schema
    assert "migration_state TEXT NOT NULL CHECK" in schema

    connection.execute(
        "INSERT INTO salt_migration_state "
        "(record_id, salt_location, migration_state) "
        "VALUES (1, 'legacy', 'pending')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO salt_migration_state "
            "(record_id, salt_location, migration_state) "
            "VALUES (1, 'current', 'complete')"
        )


def test_state_machine_allows_forward_path_and_rejects_skip() -> None:
    entry = SaltMigrationEntry(record_id="record-1")

    entry.transition(MigrationState.COPYING)
    entry.transition(MigrationState.COPIED)
    entry.transition(MigrationState.CLEANING)
    entry.transition(MigrationState.COMPLETE)

    assert entry.migration_state is MigrationState.COMPLETE
    with pytest.raises(InvalidStateTransition):
        entry.transition(MigrationState.PENDING)

    copying = SaltMigrationEntry(
        record_id="record-2",
        migration_state=MigrationState.COPYING,
    )
    copying.transition(MigrationState.COPIED)
    assert copying.migration_state is MigrationState.COPIED

    cleaning = SaltMigrationEntry(
        record_id="record-3",
        migration_state=MigrationState.CLEANING,
    )
    cleaning.transition(MigrationState.COMPLETE)
    assert cleaning.migration_state is MigrationState.COMPLETE


def test_status_transitions_from_not_started_to_completed(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
) -> None:
    assert migrator.status() is MigrationStatus.NOT_STARTED

    insert_records(connection, [(1, None, b"old-salt")])
    migrator.prepare()
    assert migrator.status() is MigrationStatus.IN_PROGRESS

    report = migrator.run()
    assert report.complete
    assert migrator.status() is MigrationStatus.COMPLETED


def test_read_fallback_coexistence_copy_then_cleanup_and_rerun(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
) -> None:
    insert_records(connection, [(1, None, b"old-salt")])

    assert migrator.read_salt(1) == b"old-salt"

    copied = migrator.copy()
    assert copied.copied == 1
    assert copied.pending == 1

    row = connection.execute(
        "SELECT salt, legacy_salt FROM records WHERE id = 1"
    ).fetchone()
    assert row["salt"] == b"old-salt"
    assert row["legacy_salt"] == b"old-salt"

    entry = migrator.get_entry(1)
    assert entry.salt_location is SaltLocation.BOTH
    assert entry.migration_state is MigrationState.COPIED
    assert migrator.read_salt(1) == b"old-salt"

    cleaned = migrator.cleanup()
    assert cleaned.cleaned == 1
    assert cleaned.complete

    row = connection.execute(
        "SELECT salt, legacy_salt FROM records WHERE id = 1"
    ).fetchone()
    assert row["salt"] == b"old-salt"
    assert row["legacy_salt"] is None

    entry = migrator.get_entry(1)
    assert entry.salt_location is SaltLocation.CURRENT
    assert entry.migration_state is MigrationState.COMPLETE

    rerun = migrator.run()
    assert rerun.copied == 0
    assert rerun.cleaned == 0
    assert rerun.pending == 0
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM salt_migration_state"
        ).fetchone()[0]
        == 1
    )


def test_two_records_share_one_salt_value(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
    mapping: SaltFieldMapping,
) -> None:
    shared_salt = b"shared-salt-value"
    insert_records(
        connection,
        [
            (1, None, shared_salt),
            (2, None, shared_salt),
        ],
    )

    report = migrator.run()
    assert report.total == 2
    assert report.copied == 2
    assert report.cleaned == 2
    assert report.clean

    rows = connection.execute(
        "SELECT id, salt, legacy_salt FROM records ORDER BY id"
    ).fetchall()
    assert [(row["id"], row["salt"], row["legacy_salt"]) for row in rows] == [
        (1, shared_salt, None),
        (2, shared_salt, None),
    ]
    assert migrator.read_salt(1) == shared_salt
    assert migrator.read_salt(2) == shared_salt

    mapping_records = [
        {"id": 1, "legacy_salt": shared_salt},
        {"id": 2, "legacy_salt": shared_salt},
    ]
    states = [
        migrate_mapping(record, fields=mapping) for record in mapping_records
    ]
    assert states == [MigrationState.COMPLETE, MigrationState.COMPLETE]
    assert all(
        record["salt"] == shared_salt and record["legacy_salt"] is None
        for record in mapping_records
    )


@pytest.mark.parametrize("empty_salt", [b"", ""])
def test_empty_salt_field_is_preserved(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
    mapping: SaltFieldMapping,
    empty_salt: bytes | str,
) -> None:
    insert_records(connection, [(1, None, empty_salt)])

    report = migrator.run()
    assert report.clean
    assert report.missing == 0

    row = connection.execute(
        "SELECT salt, legacy_salt FROM records WHERE id = 1"
    ).fetchone()
    assert row["salt"] == empty_salt
    assert row["legacy_salt"] is None
    assert migrator.read_salt(1) == empty_salt

    entry = migrator.get_entry(1)
    assert entry.salt_location is SaltLocation.CURRENT
    assert entry.migration_state is MigrationState.COMPLETE
    assert entry.salt_length == 0

    mapping_record = {"id": 2, "legacy_salt": empty_salt}
    assert migrate_mapping(mapping_record, fields=mapping) is (
        MigrationState.COMPLETE
    )
    assert mapping_record["salt"] == empty_salt
    assert mapping_record["legacy_salt"] is None


def test_neither_salt_field_has_value_is_terminal_missing(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
    mapping: SaltFieldMapping,
) -> None:
    insert_records(
        connection,
        [
            (1, None, None),
            (2, b"already-current", None),
        ],
    )

    report = migrator.run()
    assert report.total == 2
    assert report.missing == 1
    assert report.pending == 0
    assert report.conflicts == 0
    assert report.complete

    missing_entry = migrator.get_entry(1)
    assert missing_entry.salt_location is SaltLocation.MISSING
    assert missing_entry.migration_state is MigrationState.MISSING

    current_entry = migrator.get_entry(2)
    assert current_entry.salt_location is SaltLocation.CURRENT
    assert current_entry.migration_state is MigrationState.COMPLETE

    with pytest.raises(SaltNotFoundError):
        migrator.read_salt(1)
    assert migrator.read_salt(2) == b"already-current"

    with pytest.raises(SaltNotFoundError):
        read_salt(None, None, record_id="missing")
    with pytest.raises(SaltNotFoundError):
        migrate_mapping({"id": 3}, fields=mapping)


def test_missing_or_invalid_record_table_raises_schema_error(
    tmp_path: Path,
) -> None:
    database = sqlite3.connect(tmp_path / "missing-table.db")
    database.execute("CREATE TABLE other (id INTEGER PRIMARY KEY)")
    mapping = make_mapping()

    with pytest.raises(SaltSchemaError, match="does not exist"):
        SaltMigrator(database, table="records", mapping=mapping)

    database.close()

    database = sqlite3.connect(tmp_path / "missing-columns.db")
    database.execute(
        "CREATE TABLE records (id INTEGER PRIMARY KEY, unrelated BLOB)"
    )
    with pytest.raises(SaltSchemaError, match="missing columns"):
        SaltMigrator(database, mapping=mapping)
    database.close()


def test_interrupted_copy_run_can_be_rerun(
    connection: sqlite3.Connection,
    mapping: SaltFieldMapping,
) -> None:
    callbacks: list[tuple[str, int]] = []

    def interrupt_after_second_copy_batch(
        phase: str,
        batch_number: int,
        batch_size: int,
    ) -> None:
        callbacks.append((phase, batch_number))
        if phase == "copy" and batch_number == 2:
            raise RuntimeError("simulated migration interruption")

    migrator = SaltMigrator(
        connection,
        mapping=mapping,
        batch_size=2,
    )
    insert_records(
        connection,
        [
            (record_id, None, f"salt-{record_id}".encode())
            for record_id in range(1, 7)
        ],
    )

    with pytest.raises(RuntimeError, match="simulated migration"):
        migrator.run(progress=interrupt_after_second_copy_batch)

    states = [
        row[0]
        for row in connection.execute(
            "SELECT migration_state FROM salt_migration_state"
        )
    ]
    assert MigrationState.COPIED.value in states
    assert MigrationState.PENDING.value in states
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM records WHERE legacy_salt IS NOT NULL"
        ).fetchone()[0]
        > 0
    )

    resumed = migrator.run(progress=lambda phase, batch_number, size: None)
    assert resumed.complete
    assert resumed.clean
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM records WHERE legacy_salt IS NOT NULL"
        ).fetchone()[0]
        == 0
    )
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM records WHERE salt IS NULL"
        ).fetchone()[0]
        == 0
    )

    final_run = migrator.run()
    assert final_run.pending == 0
    assert final_run.copied == 0
    assert final_run.cleaned == 0
    assert migrator.status() is MigrationStatus.COMPLETED
    assert callbacks[:2] == [("copy", 1), ("copy", 2)]


def test_persisted_copying_and_cleaning_states_are_recovered(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
) -> None:
    insert_records(
        connection,
        [
            (1, None, b"copying-salt"),
            (2, b"cleaning-salt", b"cleaning-salt"),
        ],
    )
    migrator.prepare()
    connection.execute(
        "UPDATE salt_migration_state "
        "SET migration_state = 'copying' WHERE record_id = 1"
    )
    connection.execute(
        "UPDATE salt_migration_state "
        "SET migration_state = 'cleaning' WHERE record_id = 2"
    )
    connection.commit()

    report = migrator.run()
    assert report.clean

    rows = connection.execute(
        "SELECT id, salt, legacy_salt FROM records ORDER BY id"
    ).fetchall()
    assert [(row["salt"], row["legacy_salt"]) for row in rows] == [
        (b"copying-salt", None),
        (b"cleaning-salt", None),
    ]
    assert migrator.status() is MigrationStatus.COMPLETED


def test_conflicting_new_and_legacy_salts_are_preserved(
    connection: sqlite3.Connection,
    migrator: SaltMigrator,
) -> None:
    insert_records(connection, [(1, b"new-salt", b"legacy-salt")])

    report = migrator.run()
    assert report.conflicts == 1
    assert report.pending == 0

    row = connection.execute(
        "SELECT salt, legacy_salt FROM records WHERE id = 1"
    ).fetchone()
    assert row["salt"] == b"new-salt"
    assert row["legacy_salt"] == b"legacy-salt"

    entry = migrator.get_entry(1)
    assert entry.salt_location is SaltLocation.BOTH
    assert entry.migration_state is MigrationState.CONFLICT
    assert entry.last_error is not None
    assert migrator.read_salt(1) == b"new-salt"


def test_copy_only_mapping_keeps_both_fields_until_cleanup(
    mapping: SaltFieldMapping,
) -> None:
    record = {"id": 1, "legacy_salt": b"mapping-salt"}

    assert (
        migrate_mapping(record, fields=mapping, cleanup=False)
        is MigrationState.COPIED
    )
    assert record["salt"] == b"mapping-salt"
    assert record["legacy_salt"] == b"mapping-salt"

    assert migrate_mapping(record, fields=mapping) is (MigrationState.COMPLETE)
    assert record["salt"] == b"mapping-salt"
    assert record["legacy_salt"] is None


def test_file_database_is_reentrant_across_instances(
    tmp_path: Path,
    mapping: SaltFieldMapping,
) -> None:
    database_path = tmp_path / "salt-migration.db"
    connection = sqlite3.connect(database_path)
    connection.execute(
        "CREATE TABLE records ("
        "id INTEGER PRIMARY KEY, salt BLOB, legacy_salt BLOB)"
    )
    insert_records(
        connection,
        [
            (record_id, None, f"file-salt-{record_id}".encode())
            for record_id in range(1, 11)
        ],
    )
    connection.close()

    first_report = migrate_sqlite_salt_fields(
        database_path,
        table="records",
        mapping=mapping,
    )
    assert first_report.clean

    with SaltMigrator(database_path, mapping=mapping) as migrator:
        second_report = migrator.run()
        assert second_report.total == 10
        assert second_report.copied == 0
        assert second_report.cleaned == 0
        assert second_report.pending == 0
        assert migrator.status() is MigrationStatus.COMPLETED

    reopened = sqlite3.connect(database_path)
    assert (
        reopened.execute(
            "SELECT COUNT(*) FROM records WHERE legacy_salt IS NOT NULL"
        ).fetchone()[0]
        == 0
    )
    assert (
        reopened.execute(
            "SELECT COUNT(*) FROM salt_migration_state"
        ).fetchone()[0]
        == 10
    )
    reopened.close()


def test_custom_table_and_field_names(tmp_path: Path) -> None:
    database_path = tmp_path / "custom-schema.db"
    connection = sqlite3.connect(database_path)
    connection.execute(
        "CREATE TABLE user_credentials ("
        "user_id INTEGER PRIMARY KEY, "
        "new_salt TEXT, old_salt TEXT)"
    )
    connection.executemany(
        "INSERT INTO user_credentials (user_id, new_salt, old_salt) "
        "VALUES (?, ?, ?)",
        [
            (1, None, "shared-custom-salt"),
            (2, None, "shared-custom-salt"),
            (3, None, ""),
        ],
    )
    connection.commit()
    connection.close()

    mapping = SaltFieldMapping(
        record_id="user_id",
        current_salt="new_salt",
        legacy_salt="old_salt",
        state_table="user_salt_state",
    )
    report = migrate_sqlite_salt_fields(
        database_path,
        table="user_credentials",
        mapping=mapping,
    )

    assert report.total == 3
    assert report.clean

    connection = sqlite3.connect(database_path)
    rows = connection.execute(
        "SELECT user_id, new_salt, old_salt FROM user_credentials "
        "ORDER BY user_id"
    ).fetchall()
    assert rows == [
        (1, "shared-custom-salt", None),
        (2, "shared-custom-salt", None),
        (3, "", None),
    ]
    assert (
        connection.execute("SELECT COUNT(*) FROM user_salt_state").fetchone()[
            0
        ]
        == 3
    )
    connection.close()


def test_100_000_record_migration_completes_within_one_second() -> None:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE records ("
        "id INTEGER PRIMARY KEY, salt BLOB, legacy_salt BLOB)"
    )
    connection.executemany(
        "INSERT INTO records (id, legacy_salt) VALUES (?, ?)",
        (
            (record_id, f"salt-{record_id:06d}".encode())
            for record_id in range(100_000)
        ),
    )
    connection.commit()

    migrator = SaltMigrator(
        connection,
        mapping=SaltFieldMapping(),
        batch_size=10_000,
    )
    started = time.perf_counter()
    report = migrator.run()
    elapsed = time.perf_counter() - started

    assert report.total == 100_000
    assert report.copied == 100_000
    assert report.cleaned == 100_000
    assert report.clean
    assert elapsed < 1.0, f"100k migration took {elapsed:.3f} seconds"

    assert (
        connection.execute(
            "SELECT COUNT(*) FROM records WHERE legacy_salt IS NOT NULL"
        ).fetchone()[0]
        == 0
    )
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM records WHERE salt IS NULL"
        ).fetchone()[0]
        == 0
    )
    assert (
        connection.execute(
            "SELECT COUNT(*) FROM salt_migration_state "
            "WHERE migration_state = 'complete'"
        ).fetchone()[0]
        == 100_000
    )
    connection.close()
