"""Plugin registry: classes in, uniform plugins out."""
from __future__ import annotations

from typing import Iterable

from .interfaces import AttackPlugin, DefensePlugin, DetectionPlugin, Plugin


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, list[Plugin]] = {"attack": [], "detection": [], "defense": []}

    def register(self, plugin: Plugin) -> Plugin:
        if plugin.kind not in self._plugins:
            raise ValueError(f"unknown plugin kind: {plugin.kind}")
        self._plugins[plugin.kind].append(plugin)
        return plugin

    def add_all(self, plugins: Iterable[Plugin]) -> None:
        for p in plugins:
            self.register(p)

    def of_kind(self, kind: str) -> list[Plugin]:
        return list(self._plugins.get(kind, []))

    @property
    def attacks(self) -> list[AttackPlugin]:
        return [p for p in self._plugins["attack"] if isinstance(p, AttackPlugin)]

    @property
    def detections(self) -> list[DetectionPlugin]:
        return [p for p in self._plugins["detection"] if isinstance(p, DetectionPlugin)]

    @property
    def defenses(self) -> list[DefensePlugin]:
        return [p for p in self._plugins["defense"] if isinstance(p, DefensePlugin)]

    def describe(self) -> list[dict]:
        out = []
        for kind, plugins in self._plugins.items():
            for p in plugins:
                d = p.describe()
                d["kind"] = kind
                out.append(d)
        return out
