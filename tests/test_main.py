import sys

import pytest

import app.main as rdrs_main


class FakeEvent:
    def __init__(self):
        self.is_set = False
        self.wait_calls = []

    def wait(self, timeout):
        self.wait_calls.append(timeout)
        raise KeyboardInterrupt

    def set(self):
        self.is_set = True


class FakeThread:
    def __init__(self, target, args, name):
        self.target = target
        self.args = args
        self.name = name
        self.started = False
        self.joined = False

    def start(self):
        self.started = True

    def is_alive(self):
        return self.started

    def join(self):
        self.joined = True


def run_main_with_mocks(monkeypatch, argv):
    event = FakeEvent()
    threads = []

    def fake_thread(**kwargs):
        thread = FakeThread(**kwargs)
        threads.append(thread)
        return thread

    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(rdrs_main.threading, "Event", lambda: event)
    monkeypatch.setattr(rdrs_main.threading, "Thread", fake_thread)

    rdrs_main.main()

    return event, threads


def test_main_starts_both_monitors_and_shuts_down(monkeypatch, capsys):
    event, threads = run_main_with_mocks(
        monkeypatch,
        ["rdrs", "--interval", "3"]
    )

    assert len(threads) == 2

    file_thread, process_thread = threads

    assert file_thread.target is rdrs_main.start_monitoring
    assert file_thread.args == (event,)
    assert file_thread.name == "RDRS-File-Monitor"

    assert process_thread.target is rdrs_main.start_process_monitor
    assert process_thread.args == (3, event)
    assert process_thread.name == "RDRS-Process-Monitor"

    assert file_thread.started
    assert process_thread.started
    assert file_thread.joined
    assert process_thread.joined
    assert event.is_set

    output = capsys.readouterr().out
    assert "Starting RDRS monitoring system" in output
    assert "Shutdown requested" in output
    assert "monitoring system stopped" in output


def test_main_uses_default_interval(monkeypatch):
    event, threads = run_main_with_mocks(monkeypatch, ["rdrs"])

    assert threads[1].args == (5, event)


def test_main_rejects_interval_below_one(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["rdrs", "--interval", "0"])

    with pytest.raises(SystemExit) as exc:
        rdrs_main.main()

    assert exc.value.code == 2
