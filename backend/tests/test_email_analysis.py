import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, text

from app.database import migrate_email_schema, migrate_identity_schema
from app.detection.email_engine import analyze_email
from app.services.email_parser import parse_csv_record, parse_message_bytes
from app.services.sample_emails import sample_email_rows


class EmailParserTests(unittest.TestCase):
    def test_sample_dataset_has_120_rows_and_example_addresses(self):
        rows = sample_email_rows()
        self.assertEqual(len(rows), 120)
        self.assertTrue(all(row["sender_email"].endswith(".example") for row in rows))

    def test_eml_parses_identity_authentication_and_attachment_metadata(self):
        source = Path("sample_data/emails/macro_attachment.eml").read_bytes()
        parsed = parse_message_bytes(source, "macro_attachment.eml", "eml")
        self.assertEqual(parsed["source_format"], "eml")
        self.assertEqual(parsed["authentication"]["spf"], "NOT PROVIDED")
        self.assertEqual(parsed["attachments"][0]["filename"], "invoice.xlsm")
        self.assertTrue(parsed["attachments"][0]["sha256"])
        self.assertEqual(base64.b64decode(parsed["original_evidence_b64"]), source)

    def test_plain_text_without_mime_headers_is_preserved_as_body(self):
        content = b"A standalone evidence note with no email headers.\n"
        parsed = parse_message_bytes(content, "note.txt", "txt")
        self.assertIn("standalone evidence note", parsed["body"])

    def test_csv_attachment_names_are_metadata_only(self):
        parsed = parse_csv_record({"from": "Analyst <a@outside.example>", "subject": "Review", "body": "Please inspect the item.", "attachments": "file.xlsm"}, "one.csv")
        self.assertEqual(parsed["sender_email"], "a@outside.example")
        self.assertTrue(parsed["attachments"][0]["metadata_only"])
        self.assertIsNone(parsed["attachments"][0]["sha256"])


class DatabaseMigrationTests(unittest.TestCase):
    def test_additive_links_migration_preserves_existing_email_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            test_engine = create_engine(f"sqlite:///{Path(directory, 'legacy.db').as_posix()}")
            with test_engine.begin() as connection:
                connection.exec_driver_sql("CREATE TABLE emails (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
                connection.exec_driver_sql("INSERT INTO emails (id, body) VALUES ('old-email', 'preserve this evidence')")
            migrate_email_schema(test_engine)
            with test_engine.connect() as connection:
                row = connection.execute(text("SELECT id, body, links_json FROM emails WHERE id='old-email'")).one()
            self.assertEqual(tuple(row), ("old-email", "preserve this evidence", "[]"))
            test_engine.dispose()

    def test_identity_migration_adds_browser_employee_link_and_backfills(self):
        with tempfile.TemporaryDirectory() as directory:
            test_engine = create_engine(f"sqlite:///{Path(directory, 'legacy-identity.db').as_posix()}")
            with test_engine.begin() as connection:
                connection.exec_driver_sql("CREATE TABLE managed_devices (id TEXT PRIMARY KEY, employee_id TEXT NOT NULL)")
                connection.exec_driver_sql("CREATE TABLE browser_client_registrations (fingerprint_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL)")
                connection.exec_driver_sql("INSERT INTO managed_devices (id, employee_id) VALUES ('device-1', 'EMP-1')")
                connection.exec_driver_sql("INSERT INTO browser_client_registrations (fingerprint_hash, device_id) VALUES ('fingerprint-1', 'device-1')")
            migrate_identity_schema(test_engine)
            with test_engine.connect() as connection:
                row = connection.execute(text(
                    "SELECT fingerprint_hash, device_id, employee_id FROM browser_client_registrations",
                )).one()
            self.assertEqual(tuple(row), ("fingerprint-1", "device-1", "EMP-1"))
            test_engine.dispose()


class EmailDetectionTests(unittest.TestCase):
    def test_benign_internal_email_stays_low(self):
        result = analyze_email({
            "sender_name": "Operations", "sender_email": "ops@shield.example",
            "subject": "Weekly summary", "body": "The report is ready.",
            "authentication": {"spf": "PASS", "dkim": "PASS", "dmarc": "PASS"},
        }, ["shield.example"])
        self.assertEqual(result["severity"], "LOW")
        self.assertFalse(result["is_suspicious"])

    def test_credential_phishing_gets_explainable_high_score(self):
        result = analyze_email({
            "sender_name": "Account Security", "sender_email": "alert@outside.example",
            "subject": "Urgent verify your account now",
            "body": "Confirm your password within 24 hours at http://198.51.100.22/login",
            "urls": ["http://198.51.100.22/login"],
            "authentication": {"spf": "FAIL", "dkim": "FAIL", "dmarc": "FAIL"},
        }, ["shield.example"])
        self.assertTrue(result["is_phishing"])
        self.assertEqual(result["severity"], "CRITICAL")
        self.assertIn("SUSPICIOUS_URL", {item["code"] for item in result["indicators"]})

    def test_executive_identity_from_external_domain_is_flagged(self):
        result = analyze_email({
            "sender_name": "Alex Morgan CEO", "sender_email": "alex@outside.example",
            "subject": "Please review this", "body": "Please take a look.",
        }, ["shield.example"])
        self.assertTrue(result["is_impersonation"])
        self.assertIn("Suspected Impersonation", result["threat_classification"])

    def test_environment_can_adjust_rule_weights(self):
        with patch.dict("os.environ", {"SHIELD_EMAIL_RISK_WEIGHTS": '{"URGENT_LANGUAGE": 3}'}):
            result = analyze_email({"sender_email": "a@shield.example", "subject": "Act now", "body": "", "authentication": {}}, ["shield.example"])
        urgent = next(item for item in result["indicators"] if item["code"] == "URGENT_LANGUAGE")
        self.assertEqual(urgent["points"], 3)


if __name__ == "__main__":
    unittest.main()
