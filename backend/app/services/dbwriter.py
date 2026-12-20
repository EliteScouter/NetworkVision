"""The single writer for high-frequency data.

Logs, firewall events and counters, security summaries, metrics and DHCP sightings all
used to commit on their own connections, several at once. On a Galera cluster every
commit waits for cluster-wide certification and the slowest node's applier, so parallel
small commits queue behind each other and, through flow control, slow every other app
on the cluster.

Everything here goes through one queue instead: rows are collected in memory and written
every ``INTERVAL`` seconds (sooner when ``MAX_ROWS`` pile up) as multi-row INSERTs, plus any
queued statements, in ONE transaction with ONE commit, on one connection. Small, steady
write sets replicate smoothly; a single committer never queues behind itself.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy import Table
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import with_retry

log = logging.getLogger("networkvision.dbwriter")

INTERVAL = 5.0  # seconds between commits under normal load (one transaction per cycle)
MAX_ROWS = 5000  # a commit happens early once this many rows are waiting...
TX_ROWS = 5000  # ...and no single transaction carries more (keeps Galera write sets small)
INSERT_CHUNK = 1000  # rows per multi-row INSERT statement
MAX_PENDING = 200_000  # back-pressure: beyond this, new rows are dropped (and counted)

Op = Callable[[AsyncSession], Awaitable[Any]]


class DbWriter:
    def __init__(self) -> None:
        self._rows: dict[Table, list[dict[str, Any]]] = {}
        self._ops: list[tuple[Op, asyncio.Future | None]] = []
        self._pending = 0
        self._wake: asyncio.Event | None = None
        self._lock: asyncio.Lock | None = None
        self.stats = {"commits": 0, "rows": 0, "ops": 0, "dropped": 0, "failed": 0, "last_commit_s": 0.0}

    # ------------------------------------------------------------------ queueing
    def insert(self, table: Any, rows: list[dict[str, Any]]) -> None:
        """Queue rows for a multi-row INSERT (fire and forget). ``table`` is a model or Table."""
        if not rows:
            return
        if self._pending + len(rows) > MAX_PENDING:
            self.stats["dropped"] += len(rows)
            log.warning("Write queue full: dropped %d rows for %s", len(rows), getattr(table, "name", table))
            return
        t = getattr(table, "__table__", table)
        self._rows.setdefault(t, []).extend(rows)
        self._pending += len(rows)
        if self._pending >= MAX_ROWS and self._wake is not None:
            self._wake.set()

    def execute(self, op: Op) -> None:
        """Queue a statement-running callable ``op(db)`` (no commit inside); fire and forget."""
        self._ops.append((op, None))

    async def call(self, op: Op) -> Any:
        """Queue ``op(db)`` and wait for the batch it rides in to commit; returns its result."""
        fut = asyncio.get_running_loop().create_future()
        self._ops.append((op, fut))
        return await fut

    # ------------------------------------------------------------------ writing
    async def flush(self) -> int:
        """Write everything queued so far (in as many transactions as TX_ROWS needs)."""
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            written = 0
            while self._rows or self._ops:
                rows, ops = self._take()
                written += await self._commit(rows, ops)
            return written

    def _take(self) -> tuple[dict[Table, list[dict[str, Any]]], list[tuple[Op, asyncio.Future | None]]]:
        """Up to TX_ROWS rows (oldest first) plus every queued op."""
        take: dict[Table, list[dict[str, Any]]] = {}
        budget = TX_ROWS
        for t in list(self._rows):
            if budget <= 0:
                break
            rows = self._rows[t]
            take[t], rest = rows[:budget], rows[budget:]
            budget -= len(take[t])
            if rest:
                self._rows[t] = rest
            else:
                del self._rows[t]
        self._pending -= sum(len(r) for r in take.values())
        ops, self._ops = self._ops, []
        return take, ops

    async def _commit(self, rows: dict[Table, list[dict[str, Any]]], ops: list[tuple[Op, asyncio.Future | None]]) -> int:
        n = sum(len(r) for r in rows.values())
        results: list[Any] = []

        async def _tx(db: AsyncSession) -> None:
            results.clear()
            for table, data in rows.items():
                for i in range(0, len(data), INSERT_CHUNK):
                    await db.execute(table.insert(), data[i:i + INSERT_CHUNK])
            for op, _ in ops:
                results.append(await op(db))
            await db.commit()

        t0 = time.perf_counter()
        try:
            await with_retry(_tx)
        except Exception as e:  # noqa: BLE001 - isolate the bad part instead of losing the whole batch
            if len(rows) + len(ops) <= 1:
                self.stats["failed"] += max(n, len(ops))
                log.exception("Database write failed (%d rows, %d statements)", n, len(ops))
                for _, fut in ops:
                    if fut is not None and not fut.done():
                        fut.set_exception(e)
                return 0
            log.warning("Batched write failed (%s); retrying its parts separately", type(e).__name__)
            written = 0
            for table, data in rows.items():
                written += await self._commit({table: data}, [])
            for op in ops:
                written += await self._commit({}, [op])
            return written
        self.stats["commits"] += 1
        self.stats["rows"] += n
        self.stats["ops"] += len(ops)
        self.stats["last_commit_s"] = round(time.perf_counter() - t0, 3)
        for (_, fut), res in zip(ops, results, strict=True):
            if fut is not None and not fut.done():
                fut.set_result(res)
        return n

    async def run(self) -> None:
        self._wake = asyncio.Event()
        self._lock = asyncio.Lock()
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), INTERVAL)
            self._wake.clear()
            try:
                await self.flush()
            except Exception:  # noqa: BLE001 - the writer must never die
                log.exception("Database writer cycle failed")


writer = DbWriter()
