"""
asur.modules.attack
Base Attack class and AttackController — inspired by Wapiti's architecture.

Every vulnerability check module inherits from Attack, declares:
  - name        : unique string identifier
  - PRIORITY    : 0 (runs first) → 10 (runs last)
  - require     : list of module names that must complete before this one

AttackController registers modules, resolves the dependency/priority order,
and runs them against a target.
"""
from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Optional

from asur.core import logger as log
from asur.core.persister import ScanPersister


class Attack(ABC):
    """Base class for every Asur vulnerability/check module."""

    name: str = "attack"
    description: str = ""
    PRIORITY: int = 5          # 0 = highest priority (runs first), 10 = lowest
    require: list[str] = []    # names of other Attack modules that must run first

    def __init__(
        self,
        persister: ScanPersister,
        scan_id: int,
        options: Optional[dict] = None,
    ) -> None:
        self.persister = persister
        self.scan_id = scan_id
        self.options = options or {}
        self.finished = False
        self.network_errors = 0

    # ------------------------------------------------------------------
    # Abstract interface — every module implements this
    # ------------------------------------------------------------------

    @abstractmethod
    async def run(self, target) -> None:
        """Execute the attack against target. Write findings via self.add_*()."""
        ...

    # ------------------------------------------------------------------
    # Convenience finding writers
    # ------------------------------------------------------------------

    async def _write(
        self,
        severity: str,
        title: str,
        url: str,
        parameter: str = "",
        evidence: str = "",
        detail: str = "",
        category: str = "",
    ) -> None:
        self.persister.add_finding(
            scan_id=self.scan_id,
            severity=severity,
            category=category or self.name,
            title=title,
            url=url,
            parameter=parameter,
            evidence=evidence,
            detail=detail,
            module=self.name,
        )

    async def add_critical(self, title: str, url: str, **kw) -> None:
        await self._write("critical", title, url, **kw)

    async def add_high(self, title: str, url: str, **kw) -> None:
        await self._write("high", title, url, **kw)

    async def add_medium(self, title: str, url: str, **kw) -> None:
        await self._write("medium", title, url, **kw)

    async def add_low(self, title: str, url: str, **kw) -> None:
        await self._write("low", title, url, **kw)

    async def add_info(self, title: str, url: str, **kw) -> None:
        await self._write("info", title, url, **kw)


# ---------------------------------------------------------------------------
# AttackController
# ---------------------------------------------------------------------------

class AttackController:
    """
    Registers Attack subclasses, resolves PRIORITY + require[] ordering,
    and runs them sequentially against a target.
    """

    def __init__(self, persister: ScanPersister, scan_id: int) -> None:
        self.persister = persister
        self.scan_id = scan_id
        self._classes: list[type[Attack]] = []

    def register(self, attack_class: type[Attack]) -> None:
        """Register an attack module class."""
        self._classes.append(attack_class)

    def _resolve_order(self) -> list[type[Attack]]:
        """
        Return attack classes in a valid execution order:
        1. Sort by PRIORITY ascending (lower number runs first).
        2. Within same priority, honour require[] by moving dependents after dependencies.
        """
        # Map name -> class
        by_name: dict[str, type[Attack]] = {c.name: c for c in self._classes}

        # Topological sort using Kahn's algorithm
        from collections import defaultdict, deque

        in_degree: dict[str, int] = {c.name: 0 for c in self._classes}
        edges: dict[str, list[str]] = defaultdict(list)   # dep -> dependent

        for cls in self._classes:
            for req in cls.require:
                if req in by_name:
                    edges[req].append(cls.name)
                    in_degree[cls.name] += 1

        # Start with nodes that have no unmet dependencies, sorted by PRIORITY
        queue: deque[str] = deque(
            sorted(
                [n for n, deg in in_degree.items() if deg == 0],
                key=lambda n: by_name[n].PRIORITY,
            )
        )

        order: list[type[Attack]] = []
        while queue:
            name = queue.popleft()
            order.append(by_name[name])
            # Reduce in-degree of dependents; add to queue if resolved
            ready = []
            for dep in edges[name]:
                in_degree[dep] -= 1
                if in_degree[dep] == 0:
                    ready.append(dep)
            # Sort newly ready by PRIORITY before adding
            for n in sorted(ready, key=lambda n: by_name[n].PRIORITY):
                queue.append(n)

        if len(order) != len(self._classes):
            log.warn("Circular dependency detected in attack modules — running remaining in registration order")
            seen = {c.name for c in order}
            for cls in self._classes:
                if cls.name not in seen:
                    order.append(cls)

        return order

    async def run_all(self, target) -> None:
        """Run all registered modules in PRIORITY + dependency order."""
        ordered = self._resolve_order()
        total = len(ordered)
        completed: set[str] = set()

        for i, cls in enumerate(ordered, 1):
            # Check requirements are satisfied
            missing = [r for r in cls.require if r not in completed]
            if missing:
                log.warn(f"Skipping [{cls.name}] — required modules not completed: {missing}")
                continue

            log.info(f"[{i}/{total}] Running module: [bold]{cls.name}[/bold]  (priority={cls.PRIORITY})")
            instance = cls(
                persister=self.persister,
                scan_id=self.scan_id,
                options={},
            )
            try:
                await instance.run(target)
                instance.finished = True
                completed.add(cls.name)
                log.success(f"Module {cls.name} complete")
            except Exception as exc:
                log.error(f"Module {cls.name} raised: {exc}")
                completed.add(cls.name)   # still mark done so dependents can run
