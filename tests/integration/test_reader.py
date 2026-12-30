"""Needs PostgreSQL. Proves the reader account cannot write."""

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from pydantic import SecretStr

from phantomtrace.config import Settings
from phantomtrace.forensics.reader import create_reader
from phantomtrace.forensics.store import EvidenceStore

SETTINGS = Settings()  # read before the isolation fixture hides .env


def database_available() -> bool:
    if SETTINGS.db_password is None:
        return False
    try:
        EvidenceStore(SETTINGS).close()
    except psycopg.Error:
        return False
    return True


pytestmark = pytest.mark.skipif(not database_available(), reason="no PostgreSQL")


@pytest.fixture
def databases() -> Iterator[tuple[Settings, Settings]]:
    """A temporary database, plus settings for its owner and a reader."""
    unique = uuid.uuid4().hex[:12]
    database, role = f"pt_test_{unique}", f"pt_reader_{unique}"
    admin = EvidenceStore(SETTINGS)
    admin.connection.execute(f'CREATE DATABASE "{database}"')
    owner = SETTINGS.model_copy(update={"db_name": database})
    store = EvidenceStore(owner)
    store.init_schema()
    create_reader(store, role, "first-password")
    create_reader(store, role, "it's-a-new-password")  # repeatable, quoting safe
    store.close()
    password = SecretStr("it's-a-new-password")
    yield owner, owner.model_copy(update={"db_user": role, "db_password": password})
    admin.connection.execute(f'DROP DATABASE "{database}" WITH (FORCE)')
    admin.connection.execute(f'DROP ROLE "{role}"')
    admin.close()


def test_reader_can_read(databases: tuple[Settings, Settings]) -> None:
    owner, reader = databases
    writer = EvidenceStore(owner)
    writer.create_case("one", "test", None).seal()
    writer.close()
    store = EvidenceStore(reader)

    assert [case.name for case in store.cases()] == ["one"]
    store.close()


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO cases (name, source, head_hash) VALUES ('x', 'x', 'x')",
        "UPDATE cases SET source = 'x'",
        "DELETE FROM evidence_records",
        "CREATE TABLE intruder (id int)",
    ],
)
def test_reader_cannot_write(
    databases: tuple[Settings, Settings], statement: str
) -> None:
    store = EvidenceStore(databases[1])

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        store.connection.execute(statement)
    store.close()
