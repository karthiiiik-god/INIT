"""Integrated route workflow for the employee-to-investigation prototype path."""
import os
import re
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import (
    AppUser, AuthOtpChallenge, IdentityEmployee, ManagedDevice, SecurityAlertHistory,
)
from app.routes.auth import (
    create_access_request, decide_access_request, login, verify_access_request_otp,
    verify_otp,
)
from app.routes.endpoint import (
    add_security_alert_note, approve_device, endpoint_summary, ingest_endpoint_events,
    list_security_alerts, request_device_enrollment, security_alert_detail,
    seed_endpoint_reference_data, update_security_alert_status,
)
from app.schemas.endpoint import AlertNoteCreate, AlertStatusUpdate, EndpointEventBatch, EndpointEventInput
from app.schemas.identity import (
    AccessRequestCreate, AccessRequestDecision, AccessRequestVerify,
    DeviceEnrollmentRequest, LoginRequest, OtpVerifyRequest,
)
from app.security.authorization import AuthContext, require_current_user
from app.security.passwords import hash_password


ADMIN_CLIENT = "00000000-0000-4000-8000-000000000011"
EMPLOYEE_CLIENT = "00000000-0000-4000-8000-000000000012"


def make_request(path="/api/test", method="POST", client_id=ADMIN_CLIENT, cookies=None):
    values = {"X-SHIELD-Client-ID": client_id, "X-SHIELD-Device-Name": "E2E workstation"}
    header_bytes = {key.lower().encode(): value.encode() for key, value in values.items()}
    if cookies:
        header_bytes[b"cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items()).encode()
    return Request({
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "", "headers": list(header_bytes.items()),
        "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "app": FastAPI(),
    })


def response_cookies(response):
    cookies = SimpleCookie()
    for key, value in response.raw_headers:
        if key.lower() == b"set-cookie":
            cookies.load(value.decode().split(";", 1)[0])
    return {name: morsel.value for name, morsel in cookies.items()}


class ShieldEndToEndWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.mailbox = tempfile.TemporaryDirectory()
        self.environment = patch.dict(os.environ, {
            "SHIELD_OTP_MODE": "demo", "SHIELD_ENV": "development",
            "SHIELD_DEV_MAILBOX_DIR": self.mailbox.name,
        })
        self.environment.start()
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        self.db = self.Session()
        self.admin_employee = IdentityEmployee(
            employee_id="SEC-ADMIN", full_name="Security Admin", company_email="admin@shield.test",
            department="Security", designation="Investigator", assigned_role="SUPER_ADMIN",
        )
        self.db.add(AppUser(id="admin-user", employee=self.admin_employee, password_hash=hash_password("AdminPassword123")))
        self.db.commit()
        seed_endpoint_reference_data(self.db)

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()
        self.environment.stop()
        self.mailbox.cleanup()

    def _otp(self, challenge_id):
        message = Path(self.mailbox.name, f"{challenge_id}.txt").read_text(encoding="utf-8")
        return re.search(r"code is (\d{6})", message).group(1)

    def _sign_in(self, employee_id, password, client_id):
        challenge = login(LoginRequest(identifier=employee_id, password=password), make_request(client_id=client_id), self.db)
        response = Response()
        result = verify_otp(
            OtpVerifyRequest(challenge_id=challenge["challenge_id"], otp=self._otp(challenge["challenge_id"])),
            make_request("/api/auth/verify-otp", client_id=client_id), response, self.db,
        )
        return challenge, result, response_cookies(response)

    def _context(self, cookies):
        return require_current_user(make_request("/api/auth/me", "GET", cookies=cookies), self.db)

    def test_access_request_device_ingestion_detection_and_investigation(self):
        # New employee request: email OTP verification precedes administrator approval.
        request = create_access_request(AccessRequestCreate(
            employee_id="EMP-E2E", full_name="Example Employee", company_email="employee@shield.test",
            department="Finance", password="EmployeePassword123",
        ), make_request("/api/auth/access-requests"), self.db)
        request_file = max(Path(self.mailbox.name).glob("*.txt"), key=lambda item: item.stat().st_mtime)
        request_code = re.search(r"code is (\d{6})", request_file.read_text(encoding="utf-8")).group(1)
        verified = verify_access_request_otp(
            AccessRequestVerify(request_id=request["request_id"], otp=request_code),
            make_request("/api/auth/access-requests/verify"), self.db,
        )
        self.assertEqual(verified["status"], "PENDING_APPROVAL")

        _admin_challenge, admin_result, admin_cookies = self._sign_in(
            "admin@shield.test", "AdminPassword123", ADMIN_CLIENT,
        )
        self.assertEqual(admin_result["user"]["role"], "SUPER_ADMIN")
        admin = self._context(admin_cookies)
        decision = decide_access_request(
            request["request_id"], AccessRequestDecision(decision="APPROVED", reason="Verified against roster."),
            make_request("/api/admin/access-requests"), admin, self.db,
        )
        self.assertEqual(decision["status"], "APPROVED")

        # The employee's first browser is a pending device. Admin approval unlocks later MFA login.
        employee_challenge, first_login, _ = self._sign_in(
            "employee@shield.test", "EmployeePassword123", EMPLOYEE_CLIENT,
        )
        self.assertTrue(first_login["access_pending"])
        browser_device = self.db.scalar(select(ManagedDevice).where(
            ManagedDevice.employee_id == "EMP-E2E", ManagedDevice.source_mode == "BROWSER",
        ))
        self.assertEqual(browser_device.status, "PENDING")
        approve_device(browser_device.id, make_request("/api/admin/devices/approve"), admin, self.db)
        self.db.get(AuthOtpChallenge, employee_challenge["challenge_id"]).created_at = datetime.utcnow() - timedelta(seconds=61)
        self.db.commit()
        _challenge, signed_in, employee_cookies = self._sign_in(
            "employee@shield.test", "EmployeePassword123", EMPLOYEE_CLIENT,
        )
        self.assertEqual(signed_in["user"]["employee_id"], "EMP-E2E")
        employee = self._context(employee_cookies)

        # Approved employee asks for an agent; admin grants its one-time credential.
        enrollment = request_device_enrollment(
            DeviceEnrollmentRequest(device_name="Finance Windows Laptop"),
            make_request("/api/employee/devices/request", client_id=EMPLOYEE_CLIENT, cookies=employee_cookies),
            employee, self.db,
        )
        windows_id = enrollment["device"]["id"]
        self.assertEqual(enrollment["device"]["status"], "PENDING")
        approved_device = approve_device(
            windows_id, make_request("/api/admin/devices/approve", cookies=admin_cookies), admin, self.db,
        )
        token = approved_device["device_token"]

        # Five authenticated sensitive downloads are stored and trigger detection.
        session_id, start = str(uuid.uuid4()), datetime.utcnow() - timedelta(minutes=1)
        events = [EndpointEventInput(
            employee_id="EMP-E2E", device_id=windows_id, session_id=session_id,
            event_type="FILE_ACCESS", resource_identifier="Demo/CustomerExport.csv", action="DOWNLOAD",
            event_timestamp=start + timedelta(seconds=index), source="WINDOWS_SECURITY_EVENT_LOG",
            result="SUCCESS", metadata={"windows_event_id": 4663, "process_name": "EXCEL.EXE"},
        ) for index in range(5)]
        ingest_request = make_request("/api/endpoint/events")
        accepted = ingest_endpoint_events(EndpointEventBatch(events=events), ingest_request, self.db, token)
        self.assertEqual(accepted["accepted"], 5)
        summary = endpoint_summary(self.db)
        self.assertGreaterEqual(summary["critical_incidents"], 1)
        self.assertEqual(summary["endpoint_events_today"], 5)

        alerts = list_security_alerts("", "", 100, 0, self.db)["items"]
        bulk = next(row for row in alerts if row["alert_type"] == "BULK_CONFIDENTIAL_DOWNLOAD")
        detail = security_alert_detail(bulk["id"], self.db)
        self.assertEqual(len(detail["evidence"]), 5)
        add_security_alert_note(bulk["id"], AlertNoteCreate(note="Reviewed device ownership and source metadata."), admin, self.db)
        update_security_alert_status(bulk["id"], AlertStatusUpdate(status="UNDER INVESTIGATION"), admin, self.db)
        reviewed = security_alert_detail(bulk["id"], self.db)
        self.assertEqual(reviewed["status"], "UNDER INVESTIGATION")
        self.assertTrue(any(row.action == "NOTE_ADDED" for row in self.db.scalars(select(SecurityAlertHistory).where(SecurityAlertHistory.alert_id == bulk["id"]))))
        self.assertTrue(any(row.action == "STATUS_CHANGED" for row in self.db.scalars(select(SecurityAlertHistory).where(SecurityAlertHistory.alert_id == bulk["id"]))))

        # Protected resources reject requests without a valid session cookie.
        with self.assertRaises(HTTPException) as unauthenticated:
            self._context({})
        self.assertEqual(unauthenticated.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
