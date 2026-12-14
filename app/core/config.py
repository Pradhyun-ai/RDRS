import yaml
from pathlib import Path

# Find the main project directory
BASE_DIR = Path(__file__).resolve().parents[2]

def load_config():
    config_path = BASE_DIR / "config.yaml"

    with open(config_path, "r") as file:
        config = yaml.safe_load(file)

    return config

# Load configuration
config = load_config()
