
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    DateTime,
    Text,
    Boolean
)

from sqlalchemy.orm import declarative_base


# Base class for all database models
Base = declarative_base()


def current_time():
    return datetime.now(timezone.utc)


# 1. File events table

class Event(Base):

    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(50), nullable=False)
    file_path = Column(Text, nullable=False)
    previous_path = Column(Text, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=current_time)
    extension = Column(String(50))


# 2. Running processes table
class Process(Base):

    __tablename__ = "processes"

    id = Column(Integer, primary_key=True, index=True)
    process_id = Column(Integer, nullable=False)
    process_name = Column(String(255))
    cpu_percent = Column(Float)
    memory_percent = Column(Float)
    disk_write_bytes = Column(Integer)
    executable_path = Column(Text)
    parent_process_id = Column(Integer)
    parent_process_name = Column(String(255))
    timestamp = Column(DateTime(timezone=True), default=current_time)


# 3. Threat scores table
class Score(Base):

    __tablename__ = "scores"

    id = Column(Integer, primary_key=True, index=True)
    score = Column(Integer, nullable=False)
    threat_level = Column(String(50))
    triggered_signals = Column(Text)
    timestamp = Column(DateTime(timezone=True), default=current_time)


# 4. Security alerts table
class Alert(Base):

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String(100))
    message = Column(Text)
    severity = Column(String(50))
    file_path = Column(Text)
    timestamp = Column(DateTime(timezone=True), default=current_time)
    acknowledged = Column(Boolean, default=False)


# 5. Security incidents table
class Incident(Base):

    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_type = Column(String(100))
    threat_score = Column(Integer)
    threat_level = Column(String(50))
    affected_files = Column(Text)
    suspect_process = Column(String(255))
    description = Column(Text)
    status = Column(String(50), default="open")
    timestamp = Column(DateTime(timezone=True), default=current_time)


# 6. File entropy analysis history
class FileAnalysis(Base):

    __tablename__ = "file_analyses"

    id = Column(Integer, primary_key=True, index=True)
    file_path = Column(Text, nullable=False)
    entropy = Column(Float, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=current_time)