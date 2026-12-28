"""The whole path: capture -> Redis and PostgreSQL -> API -> WebSocket."""

import os
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
import redis
from fastapi.testclient import TestClient
from pydantic import SecretStr

from phantomtrace.api.app import create_app
from phantomtrace.config import Settings
from phantomtrace.forensics.store import EvidenceStore

ROOT = Path(__file__).resolve().parents[2]
SETTINGS = Settings()  # read before the isolation fixture hides .env
TOKEN = "t" * 40


def secret(value: SecretStr | None) -> str:
    return value.get_secret_value() if value else ""


def connect(database: str) -> psycopg.Connection:
    return psycopg.connect(
        host=SETTINGS.db_host,
        port=SETTINGS.db_port,
        dbname=database,
        user=SETTINGS.db_user,
        password=secret(SETTINGS.db_password),
        connect_timeout=2,
        autocommit=True,
    )


def services_available() -> bool:
    try:
        connect(SETTINGS.db_name).close()
        redis.Redis(
            host=SETTINGS.redis_host,
            port=SETTINGS.redis_port,
            password=secret(SETTINGS.redis_password) or None,
            socket_connect_timeout=1,
        ).ping()
    except (psycopg.Error, redis.RedisError):
        return False
    return True


pytestmark = pytest.mark.skipif(
    not services_available(), reason="needs PostgreSQL and Redis"
)


@pytest.fixture
def settings() -> Iterator[Settings]:
    unique = uuid.uuid4().hex
    name = f"pt_test_{unique}"
    with connect(SETTINGS.db_name) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    temporary = SETTINGS.model_copy(
        update={
            "db_name": name,
            "redis_channel": f"test:{unique}",
            "api_token": SecretStr(TOKEN),
            "api_allowed_hosts": ["testserver"],
        }
    )
    store = EvidenceStore(temporary)
    store.init_schema()
    store.close()
    yield temporary
    with connect(SETTINGS.db_name) as admin:
        admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def test_alerts_arrive_live_and_are_queryable(
    settings: Settings, tmp_path: Path
) -> None:
    pcap = tmp_path / "threat.pcap"
    script = str(ROOT / "scripts/generate_threat_sample.py")
    subprocess.run([sys.executable, script, str(pcap)], check=True, timeout=60)
    env = {
        **os.environ,
        "PHANTOMTRACE_DB_HOST": settings.db_host,
        "PHANTOMTRACE_DB_PORT": str(settings.db_port),
        "PHANTOMTRACE_DB_USER": settings.db_user,
        "PHANTOMTRACE_DB_NAME": settings.db_name,
        "PHANTOMTRACE_DB_PASSWORD": secret(settings.db_password),
        "PHANTOMTRACE_REDIS_HOST": settings.redis_host,
        "PHANTOMTRACE_REDIS_PORT": str(settings.redis_port),
        "PHANTOMTRACE_REDIS_PASSWORD": secret(settings.redis_password),
        "PHANTOMTRACE_REDIS_CHANNEL": settings.redis_channel,
    }
    command = [sys.executable, "-m", "phantomtrace", "capture", "-r", str(pcap)]
    command += ["-q", "--case", "live", "--publish"]
    auth = {"Authorization": f"Bearer {TOKEN}"}

    with TestClient(create_app(settings)) as client:
        with client.websocket_connect("/ws/events") as socket:
            socket.send_json({"token": TOKEN})
            assert socket.receive_json() == {"type": "ready"}
            time.sleep(1)  # let the Redis subscription start
            subprocess.run(command, env=env, check=True, timeout=60)

            messages = [socket.receive_json()]
            while messages[-1]["type"] != "finished":
                messages.append(socket.receive_json())

        alerts = client.get("/api/cases/live/records?kind=alert", headers=auth)
        verified = client.get("/api/cases/live/verify", headers=auth)
        incidents = client.get("/api/cases/live/incidents", headers=auth)
        missing = client.get("/api/cases/nope", headers=auth)

    live = [m for m in messages if m["type"] == "alert"]
    assert len(live) == len(alerts.json()) == 4
    assert verified.json()["ok"] is True
    assert len(incidents.json()) == 3
    assert missing.status_code == 404
