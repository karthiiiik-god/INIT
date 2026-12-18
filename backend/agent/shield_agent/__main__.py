import logging
import os
import signal
import threading
import time
import uuid

from shield_agent.client import AuthenticationRejected, EventForwarder
from shield_agent.collectors import DirectoryEventCollector, OptionalNetworkConnectionCollector, OptionalProcessCollector, RemovableMediaCollector, WindowsSecurityAuditCollector
from shield_agent.config import load_config


def main():
    logging.basicConfig(level=os.getenv("SHIELD_AGENT_LOG_LEVEL", "INFO").upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logger = logging.getLogger("shield_agent")
    config = load_config()
    if os.name != "nt":
        raise SystemExit("The SHIELD Windows endpoint agent must run on an authorized Windows device.")
    session_id = str(uuid.uuid4())
    forwarder = EventForwarder(config, session_id)
    collectors = [
        DirectoryEventCollector(forwarder, config.watch_paths),
        WindowsSecurityAuditCollector(forwarder, config.watch_paths),
        OptionalProcessCollector(forwarder, config.process_allowlist, config.poll_seconds),
        OptionalNetworkConnectionCollector(forwarder, config.network_process_allowlist, config.poll_seconds),
        RemovableMediaCollector(forwarder, config.poll_seconds),
    ]
    stopped = threading.Event()

    def stop_handler(_signum, _frame): stopped.set()
    signal.signal(signal.SIGINT, stop_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop_handler)

    forwarder.start()
    forwarder.submit("SESSION_LOGIN", "", "USER_SESSION_STARTED", "AGENT_SESSION", metadata={"collector_version": "0.1.0"})
    started = []
    last_heartbeat = time.monotonic()
    try:
        for collector in collectors:
            try:
                collector.start()
                started.append(collector)
            except RuntimeError as exc:
                logger.error("A configured collector could not start: %s", exc)
                raise
        logger.info("SHIELD agent started for device %s; monitoring %s configured folder(s).", config.device_id, len(config.watch_paths))
        while not stopped.wait(1):
            if time.monotonic() - last_heartbeat >= 60:
                forwarder.submit("SESSION_HEARTBEAT", "", "AGENT_SESSION_HEARTBEAT", "AGENT_SESSION")
                last_heartbeat = time.monotonic()
            if forwarder._fatal.is_set():
                raise AuthenticationRejected("SHIELD device authentication failed.")
    finally:
        for collector in started:
            collector.stop()
        forwarder.submit("SESSION_LOGOUT", "", "USER_SESSION_ENDED", "AGENT_SESSION")
        try:
            forwarder.flush(timeout=10)
        finally:
            forwarder.stop()
        logger.info("SHIELD agent stopped.")


if __name__ == "__main__":
    main()
