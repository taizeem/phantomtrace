"""Needs PostgreSQL. Uses a temporary database and drops it afterwards."""

import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest

from phantomtrace.config import Settings
from phantomtrace.forensics.store import EvidenceError, EvidenceStore

ROOT = Path(__file__).resolve().parents[2]
# Read at import time, before the isolation fixture hides your .env file.
SETTINGS = Settings()


def admin_connection() -> psycopg.Connection:
    assert SETTINGS.db_password is not None
    return psycopg.connect(
        host=SETTINGS.db_host,
        port=SETTINGS.db_port,
        dbname=SETTINGS.db_name,
        user=SETTINGS.db_user,
        password=SETTINGS.db_password.get_secret_value(),
        connect_timeout=2,
        autocommit=True,
    )


def database_available() -> bool:
    if SETTINGS.db_password is None:
        return False
    try:
        admin_connection().close()
    except psycopg.Error:
        return False
    return True


pytestmark = pytest.mark.skipif(not database_available(), reason="no PostgreSQL")


@pytest.fixture
def settings() -> Iterator[Settings]:
    name = f"pt_test_{uuid.uuid4().hex}"
    with admin_connection() as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    temporary = SETTINGS.model_copy(update={"db_name": name})
    store = EvidenceStore(temporary)
    store.init_schema()
    store.init_schema()  # must be safe to repeat
    store.close()
    yield temporary
    with admin_connection() as admin:
        admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def phantomtrace(settings: Settings, *args: str) -> subprocess.CompletedProcess[str]:
    assert settings.db_password is not None
    env = {
        **os.environ,
        "PHANTOMTRACE_DB_HOST": settings.db_host,
        "PHANTOMTRACE_DB_PORT": str(settings.db_port),
        "PHANTOMTRACE_DB_USER": settings.db_user,
        "PHANTOMTRACE_DB_NAME": settings.db_name,
        "PHANTOMTRACE_DB_PASSWORD": settings.db_password.get_secret_value(),
    }
    return subprocess.run(
        [sys.executable, "-m", "phantomtrace", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_capture_verify_correlate_and_detect_tampering(
    settings: Settings, tmp_path: Path
) -> None:
    pcap = tmp_path / "threat.pcap"
    script = str(ROOT / "scripts/generate_threat_sample.py")
    subprocess.run([sys.executable, script, str(pcap)], check=True, timeout=60)

    stored = phantomtrace(settings, "capture", "-r", str(pcap), "-q", "--case", "demo")
    assert stored.returncode == 0, stored.stderr
    head = stored.stdout.split("sealed: head=")[1].split()[0]

    verified = phantomtrace(settings, "evidence", "verify", "demo", "--head", head)
    assert verified.returncode == 0, verified.stdout
    incidents = phantomtrace(settings, "evidence", "incidents", "demo")
    assert "3 incident(s) from 4 alert(s)" in incidents.stdout

    store = EvidenceStore(settings)
    try:
        change = "UPDATE evidence_records SET payload = '{}' WHERE seq = 2"
        with pytest.raises(psycopg.errors.RaiseException):
            store.connection.execute(change)
        # A database administrator can switch protection off...
        store.connection.execute("ALTER TABLE evidence_records DISABLE TRIGGER USER")
        store.connection.execute(change)
    finally:
        store.close()

    # ...but the hash chain still exposes the edit.
    tampered = phantomtrace(settings, "evidence", "verify", "demo")
    assert tampered.returncode == 1
    assert "record 2 has been altered" in tampered.stdout


def test_case_names_are_unique_and_validated(settings: Settings) -> None:
    store = EvidenceStore(settings)
    try:
        store.create_case("one", "test", None)
        with pytest.raises(EvidenceError, match="already exists"):
            store.create_case("one", "test", None)
        with pytest.raises(EvidenceError, match="case names"):
            store.create_case("bad name;", "test", None)
    finally:
        store.close()


def test_missing_password_is_explained() -> None:
    with pytest.raises(EvidenceError, match="DB_PASSWORD"):
        EvidenceStore(Settings(db_password=None, _env_file=None))
