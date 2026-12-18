"""TLS-verified event forwarder with a durable, bounded SQLite outbox."""
from datetime import datetime, timezone
from contextlib import contextmanager
import json
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import uuid

from shield_agent import __version__


logger = logging.getLogger("shield_agent")
MAX_BUFFERED_EVENTS = 10_000
MAX_BATCH_SIZE = 200


class AuthenticationRejected(RuntimeError):
    pass


def default_spool_path() -> Path:
    configured = os.getenv("SHIELD_AGENT_SPOOL_PATH", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    local_app_data = os.getenv("LOCALAPPDATA", "").strip()
    root = Path(local_app_data) if local_app_data else Path.home() / ".local" / "share"
    return root / "SHIELD" / "agent-outbox.sqlite3"


class EventForwarder:
    def __init__(self, config, session_id: str):
        self.config = config
        self.session_id = session_id
        self.spool_path = Path(getattr(config, "spool_path", None) or default_spool_path()).expanduser().resolve()
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._fatal = threading.Event()
        self._thread = threading.Thread(target=self._run, name="shield-event-forwarder", daemon=True)
        self._initialize_spool()

    def _connect(self):
        connection = sqlite3.connect(self.spool_path, timeout=10)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize_spool(self):
        with self._connect() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS event_outbox (event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, queued_at TEXT NOT NULL)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_event_outbox_queued_at ON event_outbox (queued_at)")

    @property
    def pending_count(self) -> int:
        with self._lock, self._connection() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM event_outbox").fetchone()[0])

    def start(self):
        if not self._thread.is_alive():
            self._thread.start()

    def submit(self, event_type: str, resource: str, action: str, source: str, result: str = "SUCCESS", metadata=None, event_timestamp=None):
        if self._fatal.is_set():
            raise AuthenticationRejected("SHIELD rejected the device token; the agent has stopped sending events.")
        event = {
            "event_id": str(uuid.uuid4()),
            "employee_id": self.config.employee_id,
            "device_id": self.config.device_id,
            "session_id": self.session_id,
            "event_type": event_type,
            "resource_identifier": str(resource)[:512],
            "action": str(action)[:100],
            "event_timestamp": event_timestamp or datetime.now(timezone.utc).isoformat(),
            "source": source,
            "result": result,
            "metadata": {"collector_version": __version__, **(metadata or {})},
        }
        with self._lock, self._connection() as connection:
            pending = int(connection.execute("SELECT COUNT(*) FROM event_outbox").fetchone()[0])
            if pending >= MAX_BUFFERED_EVENTS:
                logger.error("Durable event buffer is full; one metadata event was dropped.")
                return
            connection.execute(
                "INSERT INTO event_outbox (event_id, payload_json, queued_at) VALUES (?, ?, ?)",
                (event["event_id"], json.dumps(event, separators=(",", ":")), datetime.now(timezone.utc).isoformat()),
            )

    def flush(self, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.pending_count == 0:
                return
            if self._fatal.is_set():
                raise AuthenticationRejected("SHIELD rejected the device token.")
            time.sleep(0.1)
        logger.warning("Metadata events remain in the durable outbox and will retry on the next agent run.")

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)

    def _take_batch(self):
        with self._lock, self._connection() as connection:
            rows = connection.execute(
                "SELECT event_id, payload_json FROM event_outbox ORDER BY queued_at, event_id LIMIT ?",
                (MAX_BATCH_SIZE,),
            ).fetchall()
        return [(event_id, json.loads(payload_json)) for event_id, payload_json in rows]

    def _delete_acked(self, event_ids):
        if not event_ids:
            return
        with self._lock, self._connect() as connection:
            connection.executemany("DELETE FROM event_outbox WHERE event_id = ?", [(event_id,) for event_id in event_ids])

    def _run(self):
        delay = 1
        while not self._stop.is_set():
            batch_rows = self._take_batch()
            if not batch_rows:
                self._stop.wait(0.25)
                continue
            event_ids, batch = zip(*batch_rows)
            request = urllib.request.Request(
                f"{self.config.api_url}/endpoint/events",
                data=json.dumps({"events": batch}, separators=(",", ":")).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-SHIELD-Device-Token": self.config.device_token},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=8) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                if payload.get("accepted", 0) + payload.get("duplicates", 0) != len(batch):
                    raise RuntimeError("SHIELD did not acknowledge the full event batch.")
                self._delete_acked(event_ids)
                delay = 1
            except urllib.error.HTTPError as exc:
                if exc.code in {401, 403, 404}:
                    self._fatal.set()
                    logger.error("SHIELD rejected endpoint authentication or registration; check the device token and registration.")
                    return
                logger.warning("SHIELD event delivery returned HTTP %s; retrying.", exc.code)
                self._stop.wait(delay)
                delay = min(delay * 2, 60)
            except (OSError, ValueError, RuntimeError) as exc:
                logger.warning("SHIELD event delivery is temporarily unavailable (%s); retrying.", type(exc).__name__)
                self._stop.wait(delay)
                delay = min(delay * 2, 60)
