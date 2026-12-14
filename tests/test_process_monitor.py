from contextlib import contextmanager
from types import SimpleNamespace

import psutil
import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Process as ProcessModel
from app.detectors import process_monitor as monitor


class FakeProcess:

    def __init__(self, pid=1234):
        self.pid = pid

    @contextmanager
    def oneshot(self):
        yield

    def name(self):
        return "test_process"

    def cpu_percent(self, interval=None):
        return 12.5

    def memory_percent(self):
        return 4.5

    def io_counters(self):
        return SimpleNamespace(write_bytes=2048)

    def exe(self):
        return "/usr/bin/test_process"

    def ppid(self):
        return 100

    def parent(self):
        return SimpleNamespace(name=lambda: "parent_process")


@pytest.fixture
def db(monkeypatch):

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    @contextmanager
    def session_context():
        session = TestingSession()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(
        monitor,
        "SessionLocal",
        session_context
    )

    yield TestingSession

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_get_process_details_returns_all_details():

    details = monitor.get_process_details(FakeProcess())

    assert details == {
        "process_id": 1234,
        "process_name": "test_process",
        "cpu_percent": 12.5,
        "memory_percent": 4.5,
        "disk_write_bytes": 2048,
        "executable_path": "/usr/bin/test_process",
        "parent_process_id": 100,
        "parent_process_name": "parent_process"
    }


def test_get_process_details_handles_access_denied():

    process = FakeProcess()

    def denied(*args, **kwargs):
        raise psutil.AccessDenied(pid=process.pid)

    process.name = denied
    process.cpu_percent = denied
    process.memory_percent = denied
    process.io_counters = denied
    process.exe = denied
    process.ppid = denied
    process.parent = denied

    details = monitor.get_process_details(process)

    assert details is not None
    assert details["process_id"] == process.pid
    assert details["process_name"] is None
    assert details["cpu_percent"] is None
    assert details["memory_percent"] is None
    assert details["disk_write_bytes"] is None
    assert details["executable_path"] is None
    assert details["parent_process_id"] is None
    assert details["parent_process_name"] is None


def test_get_process_details_handles_unsupported_io():

    process = FakeProcess()

    def unsupported_io():
        raise NotImplementedError

    process.io_counters = unsupported_io

    details = monitor.get_process_details(process)

    assert details is not None
    assert details["disk_write_bytes"] is None
    assert details["process_name"] == "test_process"


def test_get_process_details_returns_none_for_disappeared_process():

    class DisappearedProcess(FakeProcess):

        @contextmanager
        def oneshot(self):
            raise psutil.NoSuchProcess(self.pid)
            yield

    assert monitor.get_process_details(
        DisappearedProcess()
    ) is None


def test_save_process_snapshot_ignores_none():

    assert monitor.save_process_snapshot(None) is False


def test_save_process_snapshot_saves_record(db):

    details = monitor.get_process_details(FakeProcess())

    result = monitor.save_process_snapshot(details)

    assert result is True

    with db() as session:
        record = session.scalars(
            select(ProcessModel)
        ).first()

        assert record is not None
        assert record.process_id == 1234
        assert record.process_name == "test_process"
        assert record.cpu_percent == 12.5
        assert record.memory_percent == 4.5
        assert record.disk_write_bytes == 2048


def test_save_process_snapshot_handles_database_error(monkeypatch):

    def fail_session():
        raise RuntimeError("Database unavailable")

    monkeypatch.setattr(
        monitor,
        "SessionLocal",
        fail_session
    )

    details = monitor.get_process_details(FakeProcess())

    assert monitor.save_process_snapshot(details) is False


def test_prime_cpu_counters_continues_after_process_errors(monkeypatch):

    first = FakeProcess(pid=1)
    second = FakeProcess(pid=2)
    third = FakeProcess(pid=3)

    calls = []

    def denied(interval=None):
        calls.append(1)
        raise psutil.AccessDenied(pid=1)

    first.cpu_percent = denied

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: [first, second, third]
    )

    monitor.prime_cpu_counters()

    assert len(calls) == 1


def test_collect_process_snapshots_counts_collected_and_saved(
    monkeypatch,
    capsys
):

    processes = [
        FakeProcess(pid=1),
        FakeProcess(pid=2),
        FakeProcess(pid=3)
    ]

    details = {
        "process_id": 1,
        "process_name": "test"
    }

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: processes
    )

    monkeypatch.setattr(
        monitor,
        "get_process_details",
        lambda process: details
    )

    save_results = iter([True, False, True])

    monkeypatch.setattr(
        monitor,
        "save_process_snapshot",
        lambda item: next(save_results)
    )

    monitor.collect_process_snapshots()

    output = capsys.readouterr().out

    assert "Collected: 3" in output
    assert "Saved: 2" in output


def test_collect_process_snapshots_skips_disappeared_processes(
    monkeypatch,
    capsys
):

    processes = [
        FakeProcess(pid=1),
        FakeProcess(pid=2)
    ]

    def get_details(process):
        if process.pid == 1:
            raise psutil.NoSuchProcess(process.pid)
        return {"process_id": process.pid}

    saved = []

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: processes
    )

    monkeypatch.setattr(
        monitor,
        "get_process_details",
        get_details
    )

    monkeypatch.setattr(
        monitor,
        "save_process_snapshot",
        lambda details: saved.append(details) or True
    )

    monitor.collect_process_snapshots()

    output = capsys.readouterr().out

    assert len(saved) == 1
    assert saved[0]["process_id"] == 2
    assert "Collected: 1" in output
    assert "Saved: 1" in output


def test_start_process_monitor_collects_until_stopped(monkeypatch):

    calls = []

    class FakeStopEvent:

        def __init__(self):
            self.wait_count = 0

        def wait(self, interval):
            assert interval == 2
            self.wait_count += 1
            return self.wait_count >= 2

    monkeypatch.setattr(
        monitor,
        "prime_cpu_counters",
        lambda: calls.append("prime")
    )

    monkeypatch.setattr(
        monitor,
        "collect_process_snapshots",
        lambda: calls.append("collect")
    )

    monitor.start_process_monitor(
        interval=2,
        stop_event=FakeStopEvent()
    )

    assert calls == ["prime", "collect"]


def test_start_process_monitor_creates_stop_event(monkeypatch):

    calls = []

    class ImmediateStopEvent:

        def wait(self, interval):
            calls.append(interval)
            return True

    monkeypatch.setattr(
        monitor.threading,
        "Event",
        ImmediateStopEvent
    )

    monkeypatch.setattr(
        monitor,
        "prime_cpu_counters",
        lambda: calls.append("prime")
    )

    monitor.start_process_monitor(interval=5)

    assert calls == ["prime", 5]
