import os
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./aegis.db")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency for obtaining database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initializes tables and performs idempotent schema migrations."""
    from sqlalchemy import text
    import backend.models  # noqa: F401
    Base.metadata.create_all(bind=engine)

    if DATABASE_URL.startswith("sqlite"):
        with engine.connect() as conn:
            try:
                res = conn.execute(text("PRAGMA table_info(incidents);")).fetchall()
                existing_cols = {row[1] for row in res}
                cols_to_add = [
                    ("pipeline", "VARCHAR(32) DEFAULT 'functional'"),
                    ("origin", "VARCHAR(32) DEFAULT 'dashboard_run'"),
                    ("started_at", "DATETIME"),
                    ("finished_at", "DATETIME"),
                    ("failed_event_writes", "INTEGER DEFAULT 0"),
                    ("max_attempts", "INTEGER DEFAULT 3"),
                    ("pr_number", "INTEGER"),
                    ("pr_status", "VARCHAR(32)"),
                ]
                for col_name, col_def in cols_to_add:
                    if col_name not in existing_cols:
                        conn.execute(text(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def};"))
                        conn.commit()

                mon_res = conn.execute(text("PRAGMA table_info(repo_monitors);")).fetchall()
                mon_cols = {row[1] for row in mon_res}
                if "origin" not in mon_cols:
                    conn.execute(text("ALTER TABLE repo_monitors ADD COLUMN origin VARCHAR(32) DEFAULT 'dashboard_run';"))
                    conn.commit()
            except Exception:
                pass

