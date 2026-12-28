"""Fan one Redis subscription out to many WebSocket clients."""

import asyncio
import logging
from collections.abc import Iterator
from contextlib import contextmanager

import redis.asyncio
from redis.exceptions import RedisError

from phantomtrace.config import Settings

logger = logging.getLogger(__name__)


class TooManyClients(Exception):
    pass


class Broadcaster:
    def __init__(self, max_clients: int = 20, queue_size: int = 100) -> None:
        self.max_clients = max_clients
        self.queue_size = queue_size
        self.dropped = 0
        self._queues: set[asyncio.Queue[str]] = set()

    def __len__(self) -> int:
        return len(self._queues)

    @contextmanager
    def subscribe(self) -> Iterator[asyncio.Queue[str]]:
        if len(self._queues) >= self.max_clients:
            raise TooManyClients
        queue: asyncio.Queue[str] = asyncio.Queue(self.queue_size)
        self._queues.add(queue)
        try:
            yield queue
        finally:
            self._queues.discard(queue)

    def publish(self, message: str) -> None:
        for queue in self._queues:
            if queue.full():  # a slow client loses its oldest message
                queue.get_nowait()
                self.dropped += 1
            queue.put_nowait(message)


async def listen(settings: Settings, broadcaster: Broadcaster) -> None:
    """Forward Redis messages forever, reconnecting after failures."""
    password = settings.redis_password
    while True:
        client = redis.asyncio.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            password=password.get_secret_value() if password else None,
            decode_responses=True,
            socket_connect_timeout=2,
        )
        try:
            async with client.pubsub() as pubsub:
                await pubsub.subscribe(settings.redis_channel)
                async for message in pubsub.listen():
                    if message["type"] == "message":
                        broadcaster.publish(message["data"])
        except (RedisError, OSError) as error:
            logger.warning("redis lost", extra={"reason": type(error).__name__})
        finally:
            await client.aclose()
        await asyncio.sleep(2)
