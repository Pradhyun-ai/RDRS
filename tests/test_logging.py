from app.core.logging_config import get_logger


def test_system_logging():
    system = get_logger("system")
    system.info("RDRS application started")


def test_events_logging():
    events = get_logger("events")
    events.info("A file was modified")


def test_alerts_logging():
    alerts = get_logger("alerts")
    alerts.warning("Suspicious file activity detected")


def test_errors_logging():
    errors = get_logger("errors")
    errors.error("Sample error message")


def test_audit_logging():
    audit = get_logger("audit")
    audit.info("System activity recorded")
