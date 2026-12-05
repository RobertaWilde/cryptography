Salt storage migration
======================

.. currentmodule:: cryptography.salt_migration

The salt migration helpers move salts from a legacy storage field to the
current field without a destructive rename. The migration is copy-before-
cleanup: both fields contain the salt while the copy is verified, reads use
the current field and fall back to the legacy field, and the legacy field is
cleared only after the record reaches the ``complete`` state.

SQLite workflow
---------------

For an existing record table, configure its identifier and salt column names:

.. code-block:: python

    import sqlite3

    from cryptography.salt_migration import SaltFieldMapping, SaltMigrator

    connection = sqlite3.connect("application.db")
    mapping = SaltFieldMapping(
        record_id="id",
        legacy_salt="legacy_salt",
        current_salt="salt",
        state_table="salt_migration_state",
    )

    with SaltMigrator(connection, table="records", mapping=mapping) as migrator:
        report = migrator.run()

    print(report.total, report.copied, report.cleaned)

The migrator creates ``salt_migration_state`` with one row per record. Its
required columns are ``record_id``, ``salt_location`` (``legacy``,
``current``, ``both``, or ``missing``), and ``migration_state`` (``pending``,
``copying``, ``copied``, ``cleaning``, ``complete``, ``missing``,
``conflict``, or ``failed``).

During the copy phase the current field is populated but the legacy field is
retained. During cleanup the two values are compared; equal values cause the
legacy field to be set to ``NULL`` and the ledger row to become ``complete``.
Different values are marked ``conflict`` and are not overwritten. Records with
no value in either field are marked ``missing`` and do not abort the batch.

Read compatibility
-----------------

Existing read paths can use :func:`read_salt` or
:meth:`SaltMigrator.read_salt`. The current field is preferred; when it has no
value, the legacy field is used. Empty ``bytes`` and ``str`` values are
preserved as valid empty salts; ``None`` means that a field has no value.

For mappings and application-specific row objects, use
:func:`read_salt_from_mapping` and :func:`migrate_mapping`. The mapping helper
performs the same copy-before-cleanup sequence and is safe to call repeatedly.

Interruption and reentrancy
----------------------------

Calling :meth:`SaltMigrator.run` again resumes or completes the migration.
Completed records are not copied or cleaned again. Rows left in ``copying``
or ``cleaning`` are reconciled from the actual table fields on the next run.
A progress callback can be supplied to process and commit small rowid
batches; without a callback the implementation uses set-based SQL transactions
for the common bulk migration path.

The test suite includes a 100,000-record SQLite migration case that completes
in under one second on the supported development environment.

API reference
-------------

.. automodule:: cryptography.salt_migration
    :members:
    :show-inheritance:
