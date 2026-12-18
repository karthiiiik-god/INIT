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


def migrate_identity_schema(database_engine=engine):
    """Add columns used by managed browser approval without replacing existing data."""
    if database_engine.dialect.name != "sqlite":
        return
    with database_engine.begin() as connection:
        tables = {row[0] for row in connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table'",
        )}
        if "browser_client_registrations" not in tables:
            return
        registration_columns = {
            row[1] for row in connection.exec_driver_sql("PRAGMA table_info('browser_client_registrations')")
        }
        if "employee_id" not in registration_columns:
            connection.exec_driver_sql(
                "ALTER TABLE browser_client_registrations ADD COLUMN employee_id VARCHAR(80)",
            )
        if "managed_devices" in tables:
            connection.exec_driver_sql(
                """UPDATE browser_client_registrations
                   SET employee_id = (
                       SELECT managed_devices.employee_id FROM managed_devices
                       WHERE managed_devices.id = browser_client_registrations.device_id
                   )
                   WHERE employee_id IS NULL""",
            )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

