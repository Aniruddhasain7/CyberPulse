import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

class Config:
    BASE_DIR = BASE_DIR
    DB_PATH = BASE_DIR / "cyberpulse.db"

    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DB_PATH.as_posix()}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "pool_pre_ping": True,
    }

    MODEL_PATH = os.getenv("MODEL_PATH", str(BASE_DIR / "ml" / "nids_model.onnx"))
    SCALER_PATH = os.getenv("SCALER_PATH", str(BASE_DIR / "ml" / "scaler.pkl"))
    CAPTURE_IDLE_TIMEOUT = int(os.getenv("CAPTURE_IDLE_TIMEOUT", "5"))
    CORS_ORIGINS = os.getenv("CORS_ORIGINS", "http://localhost:5173")
