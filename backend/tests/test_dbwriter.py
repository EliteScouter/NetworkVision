"""The single DB writer: few, bounded commits instead of many small parallel ones."""

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table

from app.services import dbwriter
from app.services.dbwriter import DbWriter

meta = MetaData()
logs = Table("t_logs", meta, Column("id", Integer, primary_key=True), Column("msg", String(20)))
fw = Table("t_fw", meta, Column("id", Integer, primary_key=True), Column("n", Integer))


class FakeSession:
    def __init__(self, log: list, fail_on: str | None = None) -> None:
        self.log, self.fail_on, self.pending = log, fail_on, []

    async def execute(self, stmt, params=None):
        name = stmt.table.name
        if self.fail_on == name:
            raise ValueError(f"bad rows for {name}")
        self.pending.append((name, len(params) if isinstance(params, list) else 1))

    async def commit(self):
        self.log.append(list(self.pending))


class CommitLog(list):
    state: dict


@pytest.fixture
def commits(monkeypatch):
    log = CommitLog()
    state = {"fail_on": None}

    async def fake_with_retry(fn):
        return await fn(FakeSession(log, state["fail_on"]))

    monkeypatch.setattr(dbwriter, "with_retry", fake_with_retry)
    log.state = state
    return log


async def test_everything_queued_rides_one_commit(commits):
    w = DbWriter()
    w.insert(logs, [{"msg": f"l{i}"} for i in range(30)])
    w.insert(fw, [{"n": i} for i in range(10)])
    w.insert(logs, [{"msg": "late"}])

    async def op(db):
        await db.execute(fw.update(), {"n": 1})
        return "done"

    w.execute(op)
    assert await w.flush() == 41
    assert len(commits) == 1, "one transaction, one commit for all of it"
    assert commits[0] == [("t_logs", 31), ("t_fw", 10), ("t_fw", 1)]
    assert await w.flush() == 0 and len(commits) == 1  # nothing queued: no empty commits


async def test_large_backlog_is_split_into_bounded_transactions(commits, monkeypatch):
    monkeypatch.setattr(dbwriter, "TX_ROWS", 1000)
    monkeypatch.setattr(dbwriter, "INSERT_CHUNK", 400)
    w = DbWriter()
    w.insert(logs, [{"msg": "x"}] * 2500)
    assert await w.flush() == 2500
    assert len(commits) == 3
    assert all(sum(n for _, n in c) <= 1000 for c in commits)
    assert commits[0] == [("t_logs", 400), ("t_logs", 400), ("t_logs", 200)]  # multi-row INSERTs, not row by row


async def test_call_returns_result_after_commit(commits):
    import asyncio

    w = DbWriter()

    async def op(db):
        await db.execute(logs.insert(), [{"msg": "a"}])
        return [42]

    task = asyncio.create_task(w.call(op))
    await asyncio.sleep(0)
    await w.flush()
    assert await task == [42] and len(commits) == 1


async def test_a_bad_part_is_isolated_not_the_whole_batch(commits):
    commits.state["fail_on"] = "t_fw"
    w = DbWriter()
    w.insert(logs, [{"msg": "ok"}] * 5)
    w.insert(fw, [{"n": 1}] * 3)
    assert await w.flush() == 5  # the logs still land; only the broken table's rows are lost
    assert commits == [[("t_logs", 5)]]
    assert w.stats["failed"] == 3


async def test_back_pressure_drops_and_counts(commits, monkeypatch):
    monkeypatch.setattr(dbwriter, "MAX_PENDING", 10)
    w = DbWriter()
    w.insert(logs, [{"msg": "x"}] * 8)
    w.insert(logs, [{"msg": "y"}] * 5)
    assert w.stats["dropped"] == 5
    assert await w.flush() == 8
