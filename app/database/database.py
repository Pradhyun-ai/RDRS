
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.models import Base


# Locate the main project directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Create the data directory if it doesn't exist
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# SQLite database location
DATABASE_PATH = DATA_DIR / "rdrs.db"

# SQLite connection URL
DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# Create the database engine
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

# Create a database session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


def init_db():
    """
    Create all database tables if they do not exist.
    """
    Base.metadata.create_all(bind=engine)
    print(f"Database initialized: {DATABASE_PATH}")


def get_db():
    """
    Provide a database session and close it afterwards.
    """
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


if __name__ == "__main__":
    init_db()
