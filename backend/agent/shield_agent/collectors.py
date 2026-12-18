"""Narrow Windows collectors. No file contents, command lines, screenshots, or keystrokes."""
import getpass
import logging
import os
from pathlib import Path
import subprocess
import threading
import time
import xml.etree.ElementTree as ET


logger = logging.getLogger("shield_agent.collectors")


class DirectoryEventCollector:
    """Collect create/modify/delete notifications for administrator-configured roots."""
    def __init__(self, publisher, roots):
        self.publisher = publisher
        self.roots = tuple(Path(path).resolve() for path in roots)
        self.observer = None

    def _under_configured_root(self, path: str) -> bool:
        try:
            target = os.path.normcase(os.path.abspath(path))
            return any(os.path.commonpath((target, os.path.normcase(str(root)))) == os.path.normcase(str(root)) for root in self.roots)
        except (OSError, ValueError):
            return False

    def report(self, event_type: str, path: str, is_directory: bool = False):
        if is_directory or not self._under_configured_root(path):
            return
        actions = {"FILE_CREATE": "CREATED", "FILE_MODIFY": "MODIFIED", "FILE_DELETE": "DELETED"}
        if event_type in actions:
            self.publisher.submit(event_type, path, actions[event_type], "READ_DIRECTORY_CHANGES")

    def start(self):
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError as exc:
            raise RuntimeError("Install the separate agent requirements before starting file monitoring.") from exc
        collector = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event): collector.report("FILE_CREATE", event.src_path, event.is_directory)
            def on_modified(self, event): collector.report("FILE_MODIFY", event.src_path, event.is_directory)
            def on_deleted(self, event): collector.report("FILE_DELETE", event.src_path, event.is_directory)
            def on_moved(self, event):
                collector.report("FILE_DELETE", event.src_path, event.is_directory)
                collector.report("FILE_CREATE", event.dest_path, event.is_directory)

        self.observer = Observer()
        for root in self.roots:
            self.observer.schedule(Handler(), str(root), recursive=True)
        self.observer.start()

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)


class WindowsSecurityAuditCollector:
    """Read a narrow set of Security log access records for the current user and configured roots."""
    _SCRIPT = r"""
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663,4656; StartTime=(Get-Date).AddSeconds(-15)} -MaxEvents 100 -ErrorAction SilentlyContinue
foreach ($event in $events) { [Console]::Out.WriteLine('--SHIELD-EVENT--'); [Console]::Out.WriteLine($event.ToXml()) }
"""

    def __init__(self, publisher, roots, poll_seconds=15):
        self.publisher = publisher
        self.roots = tuple(Path(path).resolve() for path in roots)
        self.poll_seconds = poll_seconds
        self.username = getpass.getuser().casefold().rsplit("\\", 1)[-1]
        self._seen = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="shield-security-log", daemon=True)
        self._warned = False

    def _allowed_path(self, path: str) -> bool:
        if not path:
            return False
        target = os.path.normcase(os.path.abspath(path))
        try:
            return any(os.path.commonpath((target, os.path.normcase(str(root)))) == os.path.normcase(str(root)) for root in self.roots)
        except (ValueError, OSError):
            return False

    def parse_xml(self, source: str):
        root = ET.fromstring(source)
        namespace = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        system = root.find("e:System", namespace)
        record_node = system.find("e:EventRecordID", namespace) if system is not None else None
        id_node = system.find("e:EventID", namespace) if system is not None else None
        time_node = system.find("e:TimeCreated", namespace) if system is not None else None
        keyword_node = system.find("e:Keywords", namespace) if system is not None else None
        data = {}
        for node in root.findall(".//e:EventData/e:Data", namespace):
            data[node.attrib.get("Name", "")] = node.text or ""
        record_id = record_node.text if record_node is not None else ""
        subject = data.get("SubjectUserName", "").casefold().rsplit("\\", 1)[-1]
        if subject != self.username or not self._allowed_path(data.get("ObjectName", "")):
            return None
        event_code = int(id_node.text) if id_node is not None and (id_node.text or "").isdigit() else 0
        audit_failure = keyword_node is not None and "8010" in (keyword_node.text or "").casefold()
        denied = event_code == 4656 and audit_failure
        if event_code not in {4663, 4656} or (event_code == 4656 and not denied):
            return None
        source_time = time_node.attrib.get("SystemTime", "") if time_node is not None else ""
        return record_id, event_code, data.get("ObjectName", ""), Path(data.get("ProcessName", "")).name[:120], data.get("AccessMask", "")[:24], source_time, denied

    def poll_once(self):
        if os.name != "nt":
            return
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", self._SCRIPT],
                capture_output=True, text=True, timeout=12, check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if result.returncode != 0:
                if not self._warned:
                    logger.warning("Windows file-access audit is unavailable; enable Audit File System and matching SACLs.")
                    self._warned = True
                return
            for block in result.stdout.split("--SHIELD-EVENT--"):
                if "<Event" not in block:
                    continue
                try:
                    parsed = self.parse_xml(block.strip())
                except ET.ParseError:
                    continue
                if not parsed:
                    continue
                record_id, event_code, resource, process_name, access_mask, source_time, denied = parsed
                if record_id in self._seen:
                    continue
                self._seen.add(record_id)
                self.publisher.submit("ACCESS_DENIED" if denied else "FILE_ACCESS", resource, "ACCESS_DENIED" if denied else "ACCESS_RECORDED", "WINDOWS_SECURITY_EVENT_LOG", result="DENIED" if denied else "SUCCESS", metadata={"process_name": process_name, "access_mask": access_mask, "windows_event_id": int(record_id) if record_id.isdigit() else event_code}, event_timestamp=source_time or None)
            if len(self._seen) > 20_000:
                self._seen = set(list(self._seen)[-10_000:])
        except (OSError, subprocess.TimeoutExpired):
            if not self._warned:
                logger.warning("Windows Security event collection could not run; SHIELD continues with configured folder notifications.")
                self._warned = True

    def _run(self):
        while not self._stop.is_set():
            self.poll_once()
            self._stop.wait(self.poll_seconds)

    def start(self):
        if os.name != "nt":
            logger.info("Windows Security Event Log collector is disabled on this platform.")
            return
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=15)


class OptionalProcessCollector:
    def __init__(self, publisher, allowlist, poll_seconds=10):
        self.publisher = publisher
        self.allowlist = {item.casefold() for item in allowlist}
        self.poll_seconds = poll_seconds
        self._known = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="shield-process-collector", daemon=True)

    def _poll_once(self):
        try:
            import psutil
        except ImportError:
            return
        current = set()
        for process in psutil.process_iter(["pid", "name"]):
            try:
                name = (process.info.get("name") or "").casefold()
                pid = process.info.get("pid")
                if name and name in self.allowlist and pid is not None:
                    key = (pid, name)
                    current.add(key)
                    if key not in self._known:
                        self.publisher.submit("PROCESS_START", name, "STARTED", "PSUTIL_PROCESS", metadata={"process_name": name})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self._known = current

    def _run(self):
        while not self._stop.is_set():
            self._poll_once()
            self._stop.wait(self.poll_seconds)

    def start(self): self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread.is_alive(): self._thread.join(timeout=5)


class OptionalNetworkConnectionCollector:
    """Record remote connection metadata for an explicit process allowlist; never captures traffic contents."""
    def __init__(self, publisher, allowlist, poll_seconds=10):
        self.publisher = publisher
        self.allowlist = {item.casefold() for item in allowlist}
        self.poll_seconds = poll_seconds
        self._known = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="shield-network-collector", daemon=True)

    def _poll_once(self):
        if not self.allowlist:
            return
        try:
            import psutil
        except ImportError:
            return
        current = set()
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return
        for connection in connections:
            if not connection.raddr or not connection.pid or connection.status not in {"ESTABLISHED", "SYN_SENT"}:
                continue
            try:
                process_name = psutil.Process(connection.pid).name().casefold()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if process_name not in self.allowlist:
                continue
            remote_ip = str(connection.raddr.ip)
            remote_port = int(connection.raddr.port)
            protocol = "TCP" if connection.type == 1 else "UDP"
            key = (connection.pid, process_name, str(connection.laddr), remote_ip, remote_port, protocol)
            current.add(key)
            if key not in self._known:
                self.publisher.submit(
                    "NETWORK_CONNECTION", remote_ip, "OUTBOUND_CONNECTION", "PSUTIL_NETWORK",
                    metadata={"process_name": process_name, "remote_ip": remote_ip, "remote_port": remote_port, "protocol": protocol},
                )
        self._known = current

    def _run(self):
        while not self._stop.is_set():
            self._poll_once()
            self._stop.wait(self.poll_seconds)

    def start(self): self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread.is_alive(): self._thread.join(timeout=5)


class RemovableMediaCollector:
    def __init__(self, publisher, poll_seconds=10):
        self.publisher = publisher
        self.poll_seconds = poll_seconds
        self._known = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="shield-removable-media", daemon=True)

    def _poll_once(self):
        try:
            import psutil
        except ImportError:
            return
        current = set()
        for partition in psutil.disk_partitions(all=False):
            # Windows removable drives normally have removable flag R; only the mount point and device label are sent.
            if "removable" not in (partition.opts or "").casefold():
                continue
            key = (partition.device, partition.mountpoint)
            current.add(key)
            if key not in self._known:
                self.publisher.submit("REMOVABLE_MEDIA", partition.mountpoint, "CONNECTED", "PSUTIL_REMOVABLE_MEDIA", result="CONNECTED", metadata={"volume_label": Path(partition.device).name[:100]})
        self._known = current

    def _run(self):
        while not self._stop.is_set():
            self._poll_once()
            self._stop.wait(self.poll_seconds)

    def start(self): self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread.is_alive(): self._thread.join(timeout=5)
