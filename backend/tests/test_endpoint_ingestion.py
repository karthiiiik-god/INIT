import unittest
import uuid
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import AppUser, AuthEvent, EndpointEvent, FileSharingEvent, ForensicSession, IdentityEmployee, ManagedDevice, ResourceDepartmentAccess, SecurityAlert, SecurityAlertHistory
from app.routes.endpoint import (
    approve_device, create_device, endpoint_summary, forensic_timeline, ingest_endpoint_events, ingest_simulated_event,
    list_security_alerts, request_device_enrollment, revoke_device, seed_endpoint_reference_data,
    upsert_classification,
)
from app.schemas.endpoint import (
    EndpointEventBatch, EndpointEventInput, ManagedDeviceCreate, ResourceClassificationUpsert,
)
from app.schemas.identity import DeviceEnrollmentRequest
from app.security.authorization import AuthContext
from app.security.passwords import hash_password
from app.services.endpoint_detection import evaluate_auth_failure
from app.services.evidence_integrity import verify_event_integrity


def make_request(path="/api/endpoint/events", method="POST", scheme="http"):
    return Request({
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": scheme, "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "", "headers": [],
        "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "app": FastAPI(),
    })


class EndpointIngestionTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        self.db = self.Session()
        self.employee = IdentityEmployee(
            employee_id="E-AGENT-1", full_name="Endpoint Analyst", company_email="endpoint@shield.example",
            department="Security", designation="Investigator", assigned_role="SUPER_ADMIN",
        )
        self.user = AppUser(id="endpoint-test-user", employee=self.employee, password_hash=hash_password("StrongPass123"))
        self.db.add(self.user)
        self.db.commit()
        seed_endpoint_reference_data(self.db)
        self.actor = AuthContext(self.user, self.employee, None)
        self.sim_device = create_device(ManagedDeviceCreate(employee_id=self.employee.employee_id, device_name="Simulated Laptop"), self.actor, self.db)
        self.sim_device_id = self.sim_device["device"]["id"]
        self.agent_device = create_device(ManagedDeviceCreate(employee_id=self.employee.employee_id, device_name="Agent Laptop", source_mode="WINDOWS_AGENT"), self.actor, self.db)
        self.agent_device_id = self.agent_device["device"]["id"]
        self.session_id = str(uuid.uuid4())

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def simulated(self, event_type, resource="", action="RECORDED", result="SUCCESS", **kwargs):
        payload = EndpointEventInput(
            employee_id=self.employee.employee_id, device_id=self.sim_device_id,
            session_id=kwargs.pop("session_id", self.session_id), event_type=event_type,
            resource_identifier=resource, action=action, event_timestamp=kwargs.pop("event_timestamp", datetime.utcnow()),
            source="SIMULATED_UI", result=result, **kwargs,
        )
        return ingest_simulated_event(payload, self.actor, self.db)

    def test_registered_agent_identity_validation_dedup_and_revocation(self):
        event = EndpointEventInput(
            employee_id=self.employee.employee_id, device_id=self.agent_device_id,
            session_id=str(uuid.uuid4()), event_type="SESSION_LOGIN", resource_identifier="",
            action="USER_SESSION_STARTED", event_timestamp=datetime.utcnow(), source="AGENT_SESSION", result="SUCCESS",
        )
        batch = EndpointEventBatch(events=[event])
        token = self.agent_device["device_token"]
        first = ingest_endpoint_events(batch, make_request(), self.db, token)
        second = ingest_endpoint_events(batch, make_request(), self.db, token)
        self.assertEqual(first, {"device_id": self.agent_device_id, "accepted": 1, "duplicates": 0})
        self.assertEqual(second, {"device_id": self.agent_device_id, "accepted": 0, "duplicates": 1})

        mismatched = EndpointEventInput(
            employee_id="SOMEONE-ELSE", device_id=self.agent_device_id,
            session_id=str(uuid.uuid4()), event_type="SESSION_LOGIN", action="USER_SESSION_STARTED",
            event_timestamp=datetime.utcnow(), source="AGENT_SESSION",
        )
        with self.assertRaises(HTTPException) as denied:
            ingest_endpoint_events(EndpointEventBatch(events=[mismatched]), make_request(), self.db, token)
        self.assertEqual(denied.exception.status_code, 403)

        revoke_device(self.agent_device_id, self.db, self.actor)
        with self.assertRaises(HTTPException) as revoked:
            ingest_endpoint_events(batch, make_request(), self.db, token)
        self.assertEqual(revoked.exception.status_code, 401)

    def test_event_schema_rejects_client_supplied_severity(self):
        payload = {
            "event_id": str(uuid.uuid4()), "employee_id": self.employee.employee_id,
            "device_id": self.agent_device_id, "session_id": str(uuid.uuid4()),
            "event_type": "FILE_CREATE", "action": "CREATED", "event_timestamp": datetime.utcnow().isoformat(),
            "source": "READ_DIRECTORY_CHANGES", "severity": "CRITICAL",
        }
        with self.assertRaises(ValidationError):
            EndpointEventInput.model_validate(payload)

    def test_file_lifecycle_and_session_timeline_are_persisted(self):
        stamp = datetime.utcnow()
        self.simulated("SESSION_LOGIN", action="USER_SESSION_STARTED", event_timestamp=stamp)
        for event_type, action in (("FILE_CREATE", "CREATED"), ("FILE_MODIFY", "MODIFIED"), ("FILE_DELETE", "DELETED")):
            self.simulated(event_type, "Demo/OfficePolicy.pdf", action, event_timestamp=stamp + timedelta(seconds=1))
        self.simulated("SESSION_HEARTBEAT", action="SIMULATED_HEARTBEAT", event_timestamp=stamp + timedelta(seconds=90))
        self.simulated("SESSION_LOGOUT", action="USER_SESSION_ENDED", event_timestamp=stamp + timedelta(minutes=2))
        self.assertEqual(self.db.scalar(select(ForensicSession.status).where(ForensicSession.id == self.session_id)), "ENDED")
        self.assertEqual(self.db.scalar(select(ForensicSession.last_seen_at).where(ForensicSession.id == self.session_id)), stamp + timedelta(minutes=2))
        self.assertEqual(self.db.scalar(select(EndpointEvent.event_id).where(EndpointEvent.event_type == "FILE_CREATE")) is not None, True)
        items = forensic_timeline(self.employee.employee_id, "", 500, self.db)["items"]
        self.assertEqual(sum(row["kind"] in {"FILE_CREATE", "FILE_MODIFY", "FILE_DELETE"} for row in items), 3)
        self.assertNotIn("SESSION_HEARTBEAT", {row["kind"] for row in items})
        self.assertTrue(all(row["session_id"] == self.session_id for row in items if row["kind"].startswith("FILE_")))

    def test_detection_rules_cover_denials_bulk_downloads_restricted_access_sharing_and_usb(self):
        stamp = datetime.utcnow()
        self.simulated("ACCESS_DENIED", "Demo/CustomerExport.csv", "READ_ATTEMPT", "DENIED", event_timestamp=stamp)
        for index in range(5):
            self.simulated("FILE_ACCESS", "Demo/QuarterlyForecast.xlsx", "DOWNLOAD", event_timestamp=stamp + timedelta(seconds=index + 1))
        for index in range(3):
            self.simulated("FILE_ACCESS", "Demo/CustomerExport.csv", "READ", event_timestamp=stamp + timedelta(minutes=2, seconds=index))
        self.simulated("FILE_SHARE", "Demo/CustomerExport.csv", "SHARE", "DENIED", sharing_destination="public link", permission_status="DENIED", event_timestamp=stamp + timedelta(minutes=3))
        self.simulated("REMOVABLE_MEDIA", "E:\\", "CONNECTED", "CONNECTED", event_timestamp=stamp + timedelta(minutes=4))
        alerts = list_security_alerts("", "", 100, 0, self.db)["items"]
        types = {row["alert_type"] for row in alerts}
        self.assertTrue({"UNAUTHORIZED_ACCESS_ATTEMPT", "BULK_CONFIDENTIAL_DOWNLOAD", "REPEATED_RESTRICTED_ACCESS", "SUSPICIOUS_FILE_SHARING", "REMOVABLE_MEDIA_ACTIVITY"}.issubset(types), types)
        share = self.db.scalar(select(FileSharingEvent).where(FileSharingEvent.event_id == self.db.scalar(select(EndpointEvent.event_id).where(EndpointEvent.event_type == "FILE_SHARE"))))
        self.assertEqual(share.file_classification, "RESTRICTED")
        self.assertEqual(share.destination_type, "EXTERNAL")
        self.assertGreater(self.db.scalar(select(SecurityAlertHistory.id).where(SecurityAlertHistory.action == "CREATED").limit(1)) or 0, 0)

    def test_after_hours_login_and_failed_password_rules_create_explainable_alerts(self):
        now = datetime.utcnow()
        stamp = now.replace(hour=23, minute=0, second=0, microsecond=0)
        if stamp > now:
            stamp -= timedelta(days=1)
        self.simulated("SESSION_LOGIN", action="USER_SESSION_STARTED", event_timestamp=stamp)
        for index in range(5):
            auth = AuthEvent(employee_id=self.employee.employee_id, event_type="PASSWORD_CHECK", outcome="FAILURE", reason_code="INVALID_CREDENTIALS", created_at=datetime.utcnow() - timedelta(seconds=5-index))
            self.db.add(auth); self.db.flush(); evaluate_auth_failure(self.db, auth)
        self.db.commit()
        alerts = list_security_alerts("", "", 100, 0, self.db)["items"]
        by_type = {row["alert_type"]: row for row in alerts}
        self.assertIn("UNUSUAL_LOGIN_ACTIVITY", by_type)
        self.assertIn("MULTIPLE_FAILED_AUTHENTICATIONS", by_type)
        self.assertTrue(by_type["UNUSUAL_LOGIN_ACTIVITY"]["explanation"])
        self.assertGreaterEqual(by_type["MULTIPLE_FAILED_AUTHENTICATIONS"]["risk_score"], 70)

    def test_department_policy_and_integrity_check(self):
        upsert_classification(ResourceClassificationUpsert(
            resource_identifier="Demo/Finance/Payroll.xlsx", classification="HIGHLY_CONFIDENTIAL",
            allowed_departments=["Finance"],
        ), self.actor, self.db)
        self.simulated("FILE_ACCESS", "Demo/Finance/Payroll.xlsx", "READ")
        alert = self.db.scalar(select(SecurityAlert).where(SecurityAlert.alert_type == "CROSS_DEPARTMENT_RESOURCE_ACCESS"))
        self.assertIsNotNone(alert)
        self.assertIn("Security", alert.explanation)
        integrity = verify_event_integrity(self.db)
        self.assertTrue(integrity["valid"], integrity)

        stored = self.db.scalar(select(EndpointEvent).where(EndpointEvent.event_type == "FILE_ACCESS"))
        stored.action = "ALTERED_AFTER_INGESTION"
        tampered = verify_event_integrity(self.db)
        self.assertFalse(tampered["valid"])
        self.assertEqual(tampered["reason"], "HASH_OR_CHAIN_MISMATCH")

    def test_email_verified_employee_and_admin_device_approval_flow(self):
        requested = request_device_enrollment(
            DeviceEnrollmentRequest(device_name="Employee Managed Windows Device"),
            make_request("/api/employee/devices/request"), self.actor, self.db,
        )
        device = requested["device"]
        self.assertEqual(device["status"], "PENDING")
        pending = self.db.get(ManagedDevice, device["id"])
        self.assertIsNone(pending.token_hash)

        approved = approve_device(device["id"], make_request("/api/admin/devices/approve"), self.actor, self.db)
        self.assertEqual(approved["device"]["status"], "ACTIVE")
        self.assertTrue(approved["device_token"])
        token = approved["device_token"]
        event = EndpointEventInput(
            employee_id=self.employee.employee_id, device_id=device["id"], session_id=str(uuid.uuid4()),
            event_type="SESSION_LOGIN", action="USER_SESSION_STARTED", event_timestamp=datetime.utcnow(),
            source="AGENT_SESSION", result="SUCCESS",
        )
        accepted = ingest_endpoint_events(EndpointEventBatch(events=[event]), make_request(), self.db, token)
        self.assertEqual(accepted["accepted"], 1)
        revoke_device(device["id"], self.db, self.actor)
        with self.assertRaises(HTTPException):
            ingest_endpoint_events(EndpointEventBatch(events=[event]), make_request(), self.db, token)

    def test_sensitive_file_activity_followed_by_network_metadata_is_only_a_lead(self):
        stamp = datetime.utcnow()
        events = []
        session_id = str(uuid.uuid4())
        for index in range(5):
            events.append(EndpointEventInput(
                employee_id=self.employee.employee_id, device_id=self.agent_device_id, session_id=session_id,
                event_type="FILE_ACCESS", resource_identifier="Demo/CustomerExport.csv", action="READ",
                event_timestamp=stamp - timedelta(minutes=5) + timedelta(seconds=index),
                source="WINDOWS_SECURITY_EVENT_LOG", result="SUCCESS",
            ))
        events.append(EndpointEventInput(
            employee_id=self.employee.employee_id, device_id=self.agent_device_id, session_id=session_id,
            event_type="NETWORK_CONNECTION", resource_identifier="8.8.8.8", action="OUTBOUND_CONNECTION",
            event_timestamp=stamp, source="PSUTIL_NETWORK", result="SUCCESS",
            metadata={"process_name": "approved-tool.exe", "remote_ip": "8.8.8.8", "remote_port": 443, "protocol": "TCP"},
        ))
        ingest_endpoint_events(EndpointEventBatch(events=events), make_request(), self.db, self.agent_device["device_token"])
        alert = self.db.scalar(select(SecurityAlert).where(SecurityAlert.alert_type == "SENSITIVE_ACTIVITY_WITH_EXTERNAL_CONNECTION"))
        self.assertIsNotNone(alert)
        self.assertIn("did not observe file transfer contents", alert.explanation)

    def test_dashboard_high_risk_severity_comes_from_the_highest_scored_alert(self):
        stamp = datetime.utcnow()
        for index in range(5):
            self.simulated("FILE_ACCESS", "Demo/QuarterlyForecast.xlsx", "DOWNLOAD", event_timestamp=stamp + timedelta(seconds=index))
        self.simulated("ACCESS_DENIED", "Demo/CustomerExport.csv", "READ_ATTEMPT", "DENIED", event_timestamp=stamp + timedelta(seconds=10))

        summary = endpoint_summary(self.db)
        employee = next(item for item in summary["high_risk_employees"] if item["employee_id"] == self.employee.employee_id)
        self.assertEqual(employee["highest_severity"], "CRITICAL")
        self.assertEqual(employee["highest_score"], 95)
        self.assertGreaterEqual(employee["open_alerts"], 2)


if __name__ == "__main__":
    unittest.main()
