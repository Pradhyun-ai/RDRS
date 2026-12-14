from pathlib import Path
from loguru import logger

# Find the main project directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Create logs directory if it doesn't exist
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Remove Loguru's default terminal logger
logger.remove()

# Define the five log files
LOG_FILES = {
    "system": "system.log",
    "events": "events.log",
    "alerts": "alerts.log",
    "errors": "errors.log",
    "audit": "audit.log"
}

# Create a separate log file for each category
for channel, filename in LOG_FILES.items():

    log_level = "ERROR" if channel == "errors" else "DEBUG"

    logger.add(
        LOG_DIR / filename,
        level=log_level,
        rotation="5 MB",
        retention="10 days",
        filter=lambda record, name=channel:
            record["extra"].get("channel") == name,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
    )


def get_logger(channel):
    """
    Return a logger for the requested category.
    """

    if channel not in LOG_FILES:
        raise ValueError(f"Invalid log channel: {channel}")

    return logger.bind(channel=channel)
