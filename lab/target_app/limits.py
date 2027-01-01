"""Spending limits for playground runs that use the deployment's real model.

Counters live in memory: a restart clears them. Set a spending limit at the
model provider as well if the key must never exceed a fixed amount.
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Optional

HOUR, DAY = 3600, 86400


class RunLimiter:
    def __init__(self, per_visitor_hour: int, per_day: int,
                 clock: Callable[[], float] = time.time) -> None:
        self.per_visitor_hour = per_visitor_hour
        self.per_day = per_day
        self._clock = clock
        self._lock = threading.Lock()
        self._runs: list[tuple[float, str]] = []

    def take(self, visitor: str) -> Optional[str]:
        """Use up one run. Returns None, or which limit refused it."""
        now = self._clock()
        with self._lock:
            # Never longer than per_day, since refused runs are not recorded.
            self._runs = [r for r in self._runs if now - r[0] < DAY]
            if len(self._runs) >= self.per_day:
                return "daily_limit"
            if sum(1 for t, v in self._runs if v == visitor and now - t < HOUR) >= self.per_visitor_hour:
                return "visitor_limit"
            self._runs.append((now, visitor))
            return None
