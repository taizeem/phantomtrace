"""Send live events from a capture to Redis, without ever stopping it."""

import json
import logging
from collections.abc import Mapping
from time import monotonic

import redis

from phantomtrace.capture.models import CaptureStats
from phantomtrace.config import Settings
from phantomtrace.flows.models import iso_time
from phantomtrace.pipeline import Analysis

logger = logging.getLogger(__name__)

_RETRY_AFTER = 5.0  # seconds to stay quiet after a failure
_STATS_EVERY = 1.0


class EventPublisher:
    def __init__(self, settings: Settings, case: str | None) -> None:
        password = settings.redis_password
        self.client = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            password=password.get_secret_value() if password else None,
            socket_timeout=0.5,
            socket_connect_timeout=0.5,
        )
        self.client.ping()  # fail at startup if Redis is unreachable
        self.channel = settings.redis_channel
        self.case = case
        self.published = 0
        self.failed = 0
        self._retry_at = 0.0
        self._next_stats = 0.0

    def publish(self, result: Analysis, protocols: Mapping[str, int]) -> None:
        for alert in result.alerts:
            # JavaScript cannot hold nanoseconds exactly, so add readable time.
            when = {"time": iso_time(alert.timestamp_ns)}
            self._send("alert", alert.to_dict() | when)
        if monotonic() >= self._next_stats:
            self._next_stats = monotonic() + _STATS_EVERY
            self._send("stats", {"protocols": dict(protocols)})

    def finish(self, stats: CaptureStats, protocols: Mapping[str, int]) -> None:
        self._send(
            "finished",
            {
                "received": stats.received,
                "delivered": stats.delivered,
                "dropped": stats.dropped,
                "protocols": dict(protocols),
            },
        )
        self.client.close()

    def _send(self, kind: str, data: Mapping[str, object]) -> None:
        if monotonic() < self._retry_at:
            self.failed += 1
            return
        message = json.dumps({"type": kind, "case": self.case, "data": dict(data)})
        try:
            self.client.publish(self.channel, message)
            self.published += 1
        except redis.RedisError as error:
            self.failed += 1
            self._retry_at = monotonic() + _RETRY_AFTER
            logger.warning("publish failed", extra={"reason": type(error).__name__})
