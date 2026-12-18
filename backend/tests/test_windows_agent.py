import os
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))

from shield_agent.client import EventForwarder
from shield_agent.collectors import DirectoryEventCollector, WindowsSecurityAuditCollector
from shield_agent.config import AgentConfig


class CapturePublisher:
    def __init__(self): self.events = []
    def submit(self, *args, **kwargs): self.events.append((args, kwargs))


class WindowsAgentCollectorTests(unittest.TestCase):
    def test_configured_directory_collector_reports_file_metadata_only(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            publisher = CapturePublisher()
            collector = DirectoryEventCollector(publisher, [root])
            file_path = str(Path(root) / "report.csv")
            collector.report("FILE_CREATE", file_path)
            collector.report("FILE_MODIFY", file_path)
            collector.report("FILE_DELETE", file_path)
            collector.report("FILE_CREATE", str(Path(root) / "folder"), is_directory=True)
            collector.report("FILE_CREATE", str(Path(outside) / "private.txt"))
            self.assertEqual(len(publisher.events), 3)
            self.assertEqual([item[0][0] for item in publisher.events], ["FILE_CREATE", "FILE_MODIFY", "FILE_DELETE"])
            self.assertTrue(all(item[0][3] == "READ_DIRECTORY_CHANGES" for item in publisher.events))
            self.assertNotIn("private.txt", str(publisher.events))

    def test_security_log_collector_filters_other_users_and_out_of_scope_paths(self):
        if os.name != "nt":
            self.skipTest("Windows Security event path matching is platform-specific.")
        publisher = CapturePublisher()
        collector = WindowsSecurityAuditCollector(publisher, [Path("C:/SHIELD/Watched")])
        namespace = "http://schemas.microsoft.com/win/2004/08/events/event"
        def xml(username, path):
            return f'''<Event xmlns="{namespace}"><System><EventID>4663</EventID><EventRecordID>91</EventRecordID><TimeCreated SystemTime="2026-12-17T10:00:00.000Z"/><Keywords>0x8020000000000000</Keywords></System><EventData><Data Name="SubjectUserName">{username}</Data><Data Name="ObjectName">{path}</Data><Data Name="ProcessName">C:\\Windows\\explorer.exe</Data><Data Name="AccessMask">0x1</Data></EventData></Event>'''
        accepted = collector.parse_xml(xml(collector.username, r"C:\SHIELD\Watched\file.txt"))
        ignored_user = collector.parse_xml(xml("someone-else", r"C:\SHIELD\Watched\file.txt"))
        ignored_path = collector.parse_xml(xml(collector.username, r"C:\Users\User\private.txt"))
        self.assertIsNotNone(accepted)
        self.assertIsNone(ignored_user)
        self.assertIsNone(ignored_path)

    def test_forwarder_payload_has_required_identity_and_no_device_token(self):
        with tempfile.TemporaryDirectory() as root:
            config = AgentConfig(
                api_url="https://shield.test/api", device_id=str(uuid.uuid4()), employee_id="E-1",
                device_token="secret-device-token", watch_paths=(Path("C:/SHIELD"),), process_allowlist=frozenset(),
                spool_path=Path(root) / "outbox.sqlite3",
            )
            forwarder = EventForwarder(config, str(uuid.uuid4()))
            forwarder.submit("FILE_DELETE", r"C:\SHIELD\one.txt", "DELETED", "READ_DIRECTORY_CHANGES")
            self.assertEqual(forwarder.pending_count, 1)
            import sqlite3
            connection = sqlite3.connect(config.spool_path)
            try:
                payload = connection.execute("SELECT payload_json FROM event_outbox").fetchone()[0]
            finally:
                connection.close()
            event = json.loads(payload)
            self.assertEqual(event["employee_id"], "E-1")
            self.assertEqual(event["device_id"], config.device_id)
            self.assertEqual(event["event_type"], "FILE_DELETE")
            self.assertNotIn("device_token", payload)
            self.assertEqual(event["metadata"]["collector_version"], "0.1.0")

            # A new agent process opens the same outbox and still has the unsent event.
            restarted = EventForwarder(config, str(uuid.uuid4()))
            self.assertEqual(restarted.pending_count, 1)

    def test_durable_outbox_retries_and_deletes_only_after_server_ack(self):
        with tempfile.TemporaryDirectory() as root:
            config = AgentConfig(
                api_url="https://shield.test/api", device_id=str(uuid.uuid4()), employee_id="E-2",
                device_token="device-token", watch_paths=(Path("C:/SHIELD"),), process_allowlist=frozenset(),
                spool_path=Path(root) / "outbox.sqlite3",
            )
            offline = EventForwarder(config, str(uuid.uuid4()))
            offline.submit("FILE_CREATE", r"C:SHIELDsample.txt", "CREATED", "READ_DIRECTORY_CHANGES")
            self.assertEqual(offline.pending_count, 1)

            class AcceptedResponse:
                def __enter__(self): return self
                def __exit__(self, *_args): return False
                def read(self): return b'{"accepted":1,"duplicates":0}'

            restarted = EventForwarder(config, str(uuid.uuid4()))
            with patch("urllib.request.urlopen", return_value=AcceptedResponse()):
                restarted.start()
                deadline = time.monotonic() + 3
                while restarted.pending_count and time.monotonic() < deadline:
                    time.sleep(0.05)
                restarted.stop()
            self.assertEqual(restarted.pending_count, 0)


if __name__ == "__main__":
    unittest.main()
