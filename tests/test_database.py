from sqlalchemy import create_engine, inspect
from sqlalchemy.pool import StaticPool

from app.database import database
from app.database.models import Base


def test_init_db_creates_tables(monkeypatch):
    # Create an isolated in-memory database.
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    monkeypatch.setattr(database, "engine", test_engine)

    database.init_db()

    # Verify that all model tables were created.
    inspector = inspect(test_engine)
    tables = inspector.get_table_names()

    assert "events" in tables
    assert "processes" in tables
    assert "scores" in tables
    assert "alerts" in tables
    assert "incidents" in tables
    assert "file_analyses" in tables

    test_engine.dispose()


def test_get_db_yields_and_closes_session(monkeypatch):
    class FakeSession:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    fake_session = FakeSession()

    monkeypatch.setattr(
        database,
        "SessionLocal",
        lambda: fake_session,
    )

    generator = database.get_db()

    # The dependency should provide the session.
    yielded_session = next(generator)

    assert yielded_session is fake_session
    assert fake_session.closed is False

    # Finishing the generator should close the session.
    try:
        next(generator)
    except StopIteration:
        pass

    assert fake_session.closed is True