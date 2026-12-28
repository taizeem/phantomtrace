"""API security behaviour. Needs no database or Redis."""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.websockets import WebSocketDisconnect

from phantomtrace.api.app import create_app
from phantomtrace.api.server import run
from phantomtrace.config import Settings

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def settings(**changes: object) -> Settings:
    base = Settings(api_token=SecretStr(TOKEN), api_allowed_hosts=["testserver"])
    return base.model_copy(update=changes)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(settings(), subscribe=False)) as test_client:
        yield test_client


def test_health_is_public(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"


@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN}]
)
def test_data_needs_the_token(client: TestClient, headers: dict[str, str]) -> None:
    assert client.get("/api/cases", headers=headers).status_code == 401


def test_unknown_host_is_rejected(client: TestClient) -> None:
    response = client.get("/health", headers={"Host": "attacker.example"})

    assert response.status_code == 400


def test_limit_is_validated(client: TestClient) -> None:
    response = client.get("/api/cases/x/records?limit=100000", headers=AUTH)

    assert response.status_code in (422, 503)  # never an unbounded query


def test_websocket_delivers_events_after_authentication(client: TestClient) -> None:
    with client.websocket_connect("/ws/events") as socket:
        socket.send_json({"token": TOKEN})
        assert socket.receive_json() == {"type": "ready"}

        assert client.portal is not None
        client.portal.call(client.app.state.broadcaster.publish, '{"type":"x"}')  # type: ignore[attr-defined]

        assert socket.receive_json() == {"type": "x"}


@pytest.mark.parametrize("first", ['{"token": "wrong"}', "not json", "[]", "{}"])
def test_websocket_rejects_bad_authentication(client: TestClient, first: str) -> None:
    with client.websocket_connect("/ws/events") as socket:
        socket.send_text(first)
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()

    assert closed.value.code == 1008


def test_websocket_rejects_foreign_origin(client: TestClient) -> None:
    headers = {"origin": "https://attacker.example"}

    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/ws/events", headers=headers),
    ):
        pass


@pytest.mark.parametrize("token", [None, SecretStr("short")])
def test_weak_token_is_refused(token: SecretStr | None) -> None:
    with pytest.raises(ValueError, match="API_TOKEN"):
        create_app(settings(api_token=token))


def test_server_refuses_to_run_as_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)

    assert run(settings()) == 2
