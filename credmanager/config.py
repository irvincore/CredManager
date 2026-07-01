from __future__ import annotations

import os
import sys
from pathlib import Path


APP_NAME = "CredManager"
IDLE_LOCK_MS = 5 * 60 * 1000
CREDENTIAL_TYPES = ("Servidor", "Base de Datos", "Pagina Web")


def app_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    base_dir = app_base_dir()
    local_app_data = os.environ.get("LOCALAPPDATA")
    root = Path(local_app_data) if local_app_data else base_dir
    path = root / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


DB_FILE = data_dir() / "credmanager.db"

