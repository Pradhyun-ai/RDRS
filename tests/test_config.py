from app.core.config import config
print("Configuration loaded successfully!")
print(config)
print("Folders to monitor:", config["monitoring"]["watch_folders"])