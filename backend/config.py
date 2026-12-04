import os
import sys
from pathlib import Path


def get_bundle_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def get_data_dir() -> Path:
    if getattr(sys, "frozen", False):
        local_app_data = os.getenv("LOCALAPPDATA") or str(Path.home())
        data_dir = Path(local_app_data) / "CyberPulse"
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir
    return Path(__file__).resolve().parent


BUNDLE_DIR = get_bundle_dir()
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = get_data_dir()


class Config:
    BASE_DIR = BASE_DIR
    BUNDLE_DIR = BUNDLE_DIR
    DATA_DIR = DATA_DIR

    DB_PATH = Path(os.getenv("CYBERPULSE_DB_PATH", str(DATA_DIR / "cyberpulse.db")))
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DB_PATH.as_posix()}"

    MODEL_PATH = os.getenv("MODEL_PATH", str(BUNDLE_DIR / "ml" / "nids_model.onnx"))
    SCALER_PATH = os.getenv("SCALER_PATH", str(BUNDLE_DIR / "ml" / "scaler.pkl"))
    CYBERPULSE_MODELS_DIR = Path(
        os.getenv("CYBERPULSE_MODELS_DIR", str(BUNDLE_DIR / "ml" / "cyberpulse_models"))
    )

    FRONTEND_DIST_DIR = Path(
        os.getenv(
            "FRONTEND_DIST_DIR",
            str(
                (BUNDLE_DIR / "frontend_dist")
                if getattr(sys, "frozen", False)
                else (BASE_DIR.parent / "frontend" / "dist")
            ),
        )
    )

    CAPTURE_IDLE_TIMEOUT = int(os.getenv("CAPTURE_IDLE_TIMEOUT", "5"))
    HOST = os.getenv("CYBERPULSE_HOST", "127.0.0.1")
    PORT = int(os.getenv("CYBERPULSE_PORT", "5000"))
    CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")
