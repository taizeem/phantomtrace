import pytest

from phantomtrace.api.broadcaster import Broadcaster, TooManyClients


def test_slow_client_keeps_only_the_newest_messages() -> None:
    broadcaster = Broadcaster(queue_size=2)

    with broadcaster.subscribe() as queue:
        for message in ("a", "b", "c"):
            broadcaster.publish(message)

        assert [queue.get_nowait(), queue.get_nowait()] == ["b", "c"]
    assert broadcaster.dropped == 1
    assert len(broadcaster) == 0


def test_client_limit() -> None:
    broadcaster = Broadcaster(max_clients=1)

    with broadcaster.subscribe(), pytest.raises(TooManyClients):
        broadcaster.subscribe().__enter__()
