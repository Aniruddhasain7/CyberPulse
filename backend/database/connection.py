from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from config import Config

engine = create_engine(
    Config.SQLALCHEMY_DATABASE_URI,
    connect_args={"check_same_thread": False},
    pool_pre_ping=True,
    future=True,
)


@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
    except Exception:
        pass
    finally:
        cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    expire_on_commit=False,
)

Base = declarative_base()


def get_db():
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_existing_columns():
    """Safely add any newly introduced columns to legacy netguard_ai.db tables."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    migrations = {
        "monitoring_sessions": [
            ("mode", "VARCHAR(20) NOT NULL DEFAULT 'live'"),
            ("events_collected", "INTEGER NOT NULL DEFAULT 0"),
            ("incidents_created", "INTEGER NOT NULL DEFAULT 0"),
        ],
        "traffic_flows": [
            ("mode", "VARCHAR(20) NOT NULL DEFAULT 'live'"),
            ("data_label", "VARCHAR(30) NOT NULL DEFAULT 'Live / collected'"),
            ("urg_count", "INTEGER DEFAULT 0"),
            ("cwe_count", "INTEGER DEFAULT 0"),
            ("ece_count", "INTEGER DEFAULT 0"),
        ],
        "alerts": [
            ("incident_id", "INTEGER"),
            ("normalized_event_id", "INTEGER"),
            ("mode", "VARCHAR(20) NOT NULL DEFAULT 'live'"),
            ("data_label", "VARCHAR(30) NOT NULL DEFAULT 'Live / collected'"),
            ("risk_score", "FLOAT NOT NULL DEFAULT 0.0"),
        ],
        "system_settings": [
            ("operating_mode", "VARCHAR(20) NOT NULL DEFAULT 'live'"),
            ("asset_criticality", "VARCHAR(20) NOT NULL DEFAULT 'High'"),
            ("collect_windows_logs", "BOOLEAN NOT NULL DEFAULT 1"),
            ("collect_network_flows", "BOOLEAN NOT NULL DEFAULT 1"),
            ("collect_process_events", "BOOLEAN NOT NULL DEFAULT 1"),
            ("correlation_window_sec", "INTEGER NOT NULL DEFAULT 300"),
            ("auto_recommend_remediation", "BOOLEAN NOT NULL DEFAULT 1"),
            ("verification_threshold_pct", "FLOAT NOT NULL DEFAULT 60.0"),
            ("popup_notifications_enabled", "BOOLEAN NOT NULL DEFAULT 1"),
            ("desktop_notifications_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
            ("notification_min_risk_score", "INTEGER NOT NULL DEFAULT 0"),
            ("popup_auto_dismiss_sec", "INTEGER NOT NULL DEFAULT 8"),
            ("sound_alerts_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
        ],
    }

    with engine.begin() as conn:
        for table, cols in migrations.items():
            if table not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))


def init_db():
    import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _migrate_existing_columns()
