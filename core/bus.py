"""A tiny synchronous event bus.

The target app publishes events here; collectors subscribe. The bus is the
only channel between the app and the blue team, which keeps the two sides
independent: the app never imports the blue team, and a collector can be
swapped without touching the app.
"""
from __future__ import annotations

import threading
from collections import deque
from typing import Callable

from .interfaces import Event

Subscriber = Callable[[Event], None]


class EventBus:
    def __init__(self, history_limit: int = 2000) -> None:
        self._subs: list[Subscriber] = []
        self._lock = threading.Lock()
        # Bounded: the app is long-lived and anyone can post to it.
        self._seen: deque[Event] = deque(maxlen=history_limit)

    def subscribe(self, fn: Subscriber) -> None:
        with self._lock:
            self._subs.append(fn)

    def publish(self, event: Event) -> Event:
        with self._lock:
            self._seen.append(event)
            subs = list(self._subs)
        for fn in subs:
            fn(event)
        return event

    @property
    def history(self) -> list[Event]:
        with self._lock:
            return list(self._seen)
