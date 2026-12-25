"""Bounded state for counting over time and suppressing repeats."""

from collections import OrderedDict
from collections.abc import Hashable

_NS = 1_000_000_000


class SlidingWindow:
    """Count recent distinct values per key. The count saturates at `limit`."""

    def __init__(self, max_keys: int = 10_000) -> None:
        self.max_keys = max_keys
        self._keys: OrderedDict[Hashable, OrderedDict[Hashable, int]] = OrderedDict()

    def add(
        self, key: Hashable, value: Hashable, now: int, seconds: int, limit: int
    ) -> int:
        values = self._keys.setdefault(key, OrderedDict())
        self._keys.move_to_end(key)
        if len(self._keys) > self.max_keys:
            self._keys.popitem(last=False)

        values[value] = now
        values.move_to_end(value)
        oldest_allowed = now - seconds * _NS
        while len(values) > limit or next(iter(values.values())) < oldest_allowed:
            values.popitem(last=False)
        return len(values)


class Cooldown:
    """Allow one alert per key in each quiet period."""

    def __init__(self, max_keys: int = 10_000) -> None:
        self.max_keys = max_keys
        self._last: OrderedDict[Hashable, int] = OrderedDict()

    def allow(self, key: Hashable, now: int, seconds: int) -> bool:
        last = self._last.get(key)
        if last is not None and now - last < seconds * _NS:
            return False
        self._last[key] = now
        self._last.move_to_end(key)
        if len(self._last) > self.max_keys:
            self._last.popitem(last=False)
        return True
