import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


DATABASE_URL = os.getenv("SHIELD_DATABASE_URL")
if not DATABASE_URL:
    database_path = Path(__file__).resolve().parents[1] / "shield.db"
    DATABASE_URL = f"sqlite:///{database_path.as_posix()}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def migrate_email_schema(database_engine=engine):
    """Apply narrow, additive SQLite migrations for prior SHIELD C2 databases."""
    if database_engine.dialect.name != "sqlite":
        return
    with database_engine.begin() as connection:
        columns = connection.exec_driver_sql("PRAGMA table_info('emails')").fetchall()
        if columns and "links_json" not in {column[1] for column in columns}:
            connection.exec_driver_sql("ALTER TABLE emails ADD COLUMN links_json TEXT NOT NULL DEFAULT '[]'")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

