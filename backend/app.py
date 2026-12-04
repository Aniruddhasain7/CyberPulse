import sys
from contextlib import asynccontextmanager
from pathlib import Path

sys.dont_write_bytecode = True

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from capture.packet_capture import reset_capture_state
from config import Config
from database.connection import SessionLocal, init_db
from detection.ml_engine import ensure_cyberpulse_models
from models import MonitoringSession, get_or_create_settings, seed_default_attack_types
from routes.alert_routes import router as alert_router
from routes.monitoring_routes import router as monitoring_router
from routes.incident_routes import router as incident_router
from routes.system_routes import router as system_router
from routes.traffic_routes import router as traffic_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_cyberpulse_models()
    reset_capture_state()

    db = SessionLocal()
    try:
        seed_default_attack_types(db)
        db.query(MonitoringSession).filter_by(status="Running").update({"status": "Stopped"})
        db.commit()
        get_or_create_settings(db)
    except Exception:
        db.rollback()
    finally:
        db.close()

    yield

    reset_capture_state()


def create_app() -> FastAPI:
    init_db()
    app = FastAPI(
        title="CyberPulse AI",
        description="AI-Assisted Threat Detection, Attack Correlation & Verified Adaptive Response Platform",
        version="2.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(monitoring_router)
    app.include_router(alert_router)
    app.include_router(traffic_router)
    app.include_router(system_router)
    app.include_router(incident_router)

    @app.get("/api/health")
    def health():
        return {
            "status": "healthy",
            "service": "CyberPulse AI",
            "backend": "FastAPI + SQLAlchemy + SQLite",
        }

    dist_dir = Path(Config.FRONTEND_DIST_DIR)
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/")
        def serve_index():
            return FileResponse(str(dist_dir / "index.html"))

        @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
        def serve_spa(full_path: str):
            if full_path.startswith("api/") or full_path == "api":
                return JSONResponse({"detail": "API endpoint not found"}, status_code=404)
            candidate = dist_dir / full_path
            if candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(dist_dir / "index.html"))
    else:
        @app.get("/")
        def home():
            return {
                "name": "CyberPulse AI",
                "message": "CyberPulse AI FastAPI backend is running",
                "status": "success",
                "workflow": "Collect -> Normalize -> Correlate -> AI/ML -> Reconstruct -> Risk Score -> Recommend -> Approve & Execute -> Verify -> Report",
            }

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=Config.HOST, port=Config.PORT, log_level="info")
