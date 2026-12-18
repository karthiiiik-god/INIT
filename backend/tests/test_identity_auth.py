import os
import re
import importlib
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import (
    AppUser, AuthOtpChallenge, AuthSessionDevice, BrowserClientRegistration,
    IdentityAccessRequest, IdentityEmployee, ManagedDevice,
)
from app.routes.auth import (
    create_access_request, decide_access_request, login, resend_login_otp,
    set_employee_status, verify_access_request_otp, verify_otp,
)
from app.routes.endpoint import approve_device
from app.schemas.identity import (
    AccessRequestCreate, AccessRequestDecision, AccessRequestVerify,
    EmployeeStatusUpdate, LoginRequest, OtpResendRequest, OtpVerifyRequest,
)
from app.security.authorization import AuthContext, require_current_user
from app.security.passwords import hash_password, verify_password
from app.security.tokens import _load_development_secret, hash_session_token


CLIENT_ID = "00000000-0000-4000-8000-000000000001"


def make_request(path="/api/auth/login", method="POST", cookies=None, headers=None):
    merged = {"X-SHIELD-Client-ID": CLIENT_ID, "X-SHIELD-Device-Name": "Test browser"}
    merged.update(headers or {})
    header_bytes = {key.lower().encode(): value.encode() for key, value in merged.items()}
    if cookies:
        header_bytes[b"cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items()).encode()
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "", "headers": list(header_bytes.items()),
        "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "app": FastAPI(),
    }
    return Request(scope)


def response_cookies(response):
    cookies = SimpleCookie()
    for key, value in response.raw_headers:
        if key.lower() == b"set-cookie":
            cookies.load(value.decode().split(";", 1)[0])
    return {name: morsel.value for name, morsel in cookies.items()}


class IdentityAuthApiTests(unittest.TestCase):
    def setUp(self):
        self.mailbox = tempfile.TemporaryDirectory()
        self.env_patch = patch.dict(os.environ, {
            "SHIELD_OTP_MODE": "demo", "SHIELD_ENV": "development",
            "SHIELD_DEV_MAILBOX_DIR": self.mailbox.name,
        })
        self.env_patch.start()
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        @event.listens_for(self.engine, "connect")
        def enable_foreign_keys(connection, _record):
            connection.execute("PRAGMA foreign_keys=ON")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        self.db = self.Session()
        employee = IdentityEmployee(
            employee_id="SEC-001", full_name="Security Admin", company_email="admin@shield.test",
            department="Security", designation="Analyst", assigned_role="SUPER_ADMIN",
        )
        self.admin = AppUser(id="test-admin", employee=employee, password_hash=hash_password("StrongPass123"))
        self.db.add(self.admin)
        self.employee = IdentityEmployee(
            employee_id="EMP-001", full_name="Test Employee", company_email="employee@shield.test",
            department="Finance", designation="Analyst", assigned_role="EMPLOYEE",
        )
        self.db.add(self.employee)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()
        self.env_patch.stop()
        self.mailbox.cleanup()

    def _begin_login(self, identifier="admin@shield.test", password="StrongPass123"):
        return login(LoginRequest(identifier=identifier, password=password), make_request(), self.db)

    def _code(self, challenge_id):
        message = Path(self.mailbox.name, f"{challenge_id}.txt").read_text(encoding="utf-8")
        return re.search(r"code is (\d{6})", message).group(1)

    def _verify(self, challenge, code, client_id=CLIENT_ID):
        response = Response()
        request = make_request("/api/auth/verify-otp", headers={"X-SHIELD-Client-ID": client_id})
        result = verify_otp(OtpVerifyRequest(challenge_id=challenge["challenge_id"], otp=code), request, response, self.db)
        return result, response_cookies(response)

    def _context(self, cookies):
        return require_current_user(make_request("/api/auth/me", "GET", cookies), self.db)

    def _admin_context(self):
        challenge = self._begin_login()
        _, cookies = self._verify(challenge, self._code(challenge["challenge_id"]))
        return self._context(cookies)

    def test_development_secret_is_stable_between_backend_reloads(self):
        secret_path = Path(self.mailbox.name, "stable-dev-secret")
        first = _load_development_secret(secret_path)
        second = _load_development_secret(secret_path)
        self.assertEqual(first, second)
        self.assertGreaterEqual(len(first), 32)

        # Model a live challenge being verified after the backend module reloads.
        challenge = self._begin_login()
        code = self._code(challenge["challenge_id"])
        import app.security.tokens as token_module
        configured_secret = token_module._configured_secret
        importlib.reload(token_module)
        self.assertEqual(token_module._configured_secret, configured_secret)
        result, cookies = self._verify(challenge, code)
        self.assertEqual(result["user"]["employee_id"], "SEC-001")
        self.assertTrue(cookies.get("shield_session"))

    def _register_approved_browser(self, employee_id, client_id=CLIENT_ID):
        device = ManagedDevice(
            id=str(uuid.uuid4()), employee_id=employee_id, device_name=f"Approved browser {employee_id}",
            platform="BROWSER", source_mode="BROWSER", status="ACTIVE",
        )
        self.db.add(device)
        self.db.add(BrowserClientRegistration(
            fingerprint_hash=hash_session_token(client_id), employee_id=employee_id, device_id=device.id,
        ))
        self.db.commit()
        return device

    def test_login_otp_is_not_returned_and_first_superadmin_device_bootstraps(self):
        challenge = self._begin_login()
        self.assertEqual(challenge["delivery_method"], "DEVELOPMENT_MAILBOX")
        self.assertNotIn("otp", challenge)
        self.assertNotIn("demo_otp", challenge)
        message_path = Path(self.mailbox.name, f"{challenge['challenge_id']}.txt")
        code = self._code(challenge["challenge_id"])
        wrong = "000000" if code != "000000" else "000001"
        with self.assertRaises(HTTPException) as error:
            self._verify(challenge, wrong)
        self.assertEqual(error.exception.status_code, 400)

        result, cookies = self._verify(challenge, code)
        self.assertEqual(result["user"]["role"], "SUPER_ADMIN")
        self.assertTrue(cookies.get("shield_session"))
        self.assertFalse(message_path.exists())
        context = self._context(cookies)
        self.assertEqual(context.employee.employee_id, "SEC-001")
        self.assertIsNotNone(self.db.get(AuthSessionDevice, context.session.id))

        with self.assertRaises(HTTPException) as replay:
            self._verify(challenge, code)
        self.assertEqual(replay.exception.status_code, 400)

    def test_repeated_signin_reuses_the_single_active_code(self):
        first = self._begin_login()
        stored = self.db.get(AuthOtpChallenge, first["challenge_id"])
        stored.created_at = datetime.utcnow() - timedelta(seconds=75)
        self.db.commit()
        second = self._begin_login()
        self.assertEqual(first["challenge_id"], second["challenge_id"])
        self.assertEqual(len(list(Path(self.mailbox.name).glob("*.txt"))), 1)
        result, cookies = self._verify(second, self._code(second["challenge_id"]))
        self.assertEqual(result["user"]["role"], "SUPER_ADMIN")
        self.assertTrue(cookies.get("shield_session"))

    def test_unknown_browser_gets_pending_device_until_approved(self):
        self.db.add(AppUser(id="test-employee", employee=self.employee, password_hash=hash_password("EmployeePass123")))
        self.db.commit()
        challenge = self._begin_login("employee@shield.test", "EmployeePass123")
        result, cookies = self._verify(challenge, self._code(challenge["challenge_id"]))
        self.assertTrue(result["access_pending"])
        self.assertFalse(cookies.get("shield_session"))
        device = self.db.scalar(select(ManagedDevice).where(ManagedDevice.employee_id == self.employee.employee_id))
        self.assertEqual(device.status, "PENDING")

        actor = self._admin_context()
        approved = approve_device(device.id, make_request("/api/admin/devices/approve"), actor, self.db)
        self.assertEqual(approved["device"]["status"], "ACTIVE")
        latest = self.db.get(AuthOtpChallenge, challenge["challenge_id"])
        latest.created_at = datetime.utcnow() - timedelta(seconds=61)
        self.db.commit()
        next_challenge = self._begin_login("employee@shield.test", "EmployeePass123")
        result, cookies = self._verify(next_challenge, self._code(next_challenge["challenge_id"]))
        self.assertEqual(result["user"]["employee_id"], self.employee.employee_id)
        self.assertTrue(cookies.get("shield_session"))
        context = self._context(cookies)
        device.status = "REVOKED"
        self.db.commit()
        with self.assertRaises(HTTPException) as revoked:
            self._context(cookies)
        self.assertEqual(revoked.exception.status_code, 401)

    def test_suspending_employee_revokes_session_and_suspends_device(self):
        self.db.add(AppUser(id="test-employee", employee=self.employee, password_hash=hash_password("EmployeePass123")))
        self.db.commit()
        self._register_approved_browser(self.employee.employee_id)
        challenge = self._begin_login("employee@shield.test", "EmployeePass123")
        _, cookies = self._verify(challenge, self._code(challenge["challenge_id"]))
        actor = self._admin_context()

        result = set_employee_status(
            self.employee.employee_id, EmployeeStatusUpdate(account_status="SUSPENDED"),
            make_request("/api/admin/employees/EMP-001/status"), actor, self.db,
        )
        self.assertEqual(result["account_status"], "SUSPENDED")
        device = self.db.scalar(select(ManagedDevice).where(ManagedDevice.employee_id == self.employee.employee_id))
        self.assertEqual(device.status, "SUSPENDED")
        with self.assertRaises(HTTPException) as blocked:
            self._context(cookies)
        self.assertEqual(blocked.exception.status_code, 401)

    def test_access_request_verifies_email_then_admin_approves_employee(self):
        payload = AccessRequestCreate(
            employee_id="NEW-001", full_name="New Employee", company_email="new@shield.test",
            department="Finance", password="GoodPassword123",
        )
        response = create_access_request(payload, make_request("/api/auth/access-requests"), self.db)
        self.assertEqual(response["delivery_method"], "DEVELOPMENT_MAILBOX")
        self.assertNotIn("otp", response)
        message_file = max(Path(self.mailbox.name).glob("*.txt"), key=lambda path: path.stat().st_mtime)
        code = re.search(r"code is (\d{6})", message_file.read_text(encoding="utf-8")).group(1)
        verified = verify_access_request_otp(
            AccessRequestVerify(request_id=response["request_id"], otp=code),
            make_request("/api/auth/access-requests/verify"), self.db,
        )
        self.assertEqual(verified["status"], "PENDING_APPROVAL")
        access_request = self.db.get(IdentityAccessRequest, response["request_id"])
        self.assertEqual(access_request.status, "PENDING_APPROVAL")

        actor = self._admin_context()
        decision = decide_access_request(
            response["request_id"], AccessRequestDecision(decision="APPROVED"),
            make_request("/api/admin/access-requests"), actor, self.db,
        )
        self.assertEqual(decision["status"], "APPROVED")
        created = self.db.get(IdentityEmployee, "NEW-001")
        self.assertEqual(created.account_status, "ACTIVE")
        self.assertTrue(verify_password("GoodPassword123", created.user.password_hash))

    def test_access_request_can_be_rejected_and_invalid_otp_is_limited(self):
        response = create_access_request(AccessRequestCreate(
            employee_id="NEW-002", full_name="Pending Employee", company_email="pending@shield.test",
            department="Legal", password="GoodPassword123",
        ), make_request("/api/auth/access-requests"), self.db)
        message_file = max(Path(self.mailbox.name).glob("*.txt"), key=lambda path: path.stat().st_mtime)
        code = re.search(r"code is (\d{6})", message_file.read_text(encoding="utf-8")).group(1)
        with self.assertRaises(HTTPException):
            verify_access_request_otp(AccessRequestVerify(request_id=response["request_id"], otp="000000" if code != "000000" else "000001"), make_request(), self.db)
        verified = verify_access_request_otp(AccessRequestVerify(request_id=response["request_id"], otp=code), make_request(), self.db)
        actor = self._admin_context()
        rejected = decide_access_request(response["request_id"], AccessRequestDecision(decision="REJECTED", reason="Not on company roster."), make_request(), actor, self.db)
        self.assertEqual(rejected["status"], "REJECTED")
        self.assertIsNone(self.db.get(IdentityEmployee, "NEW-002"))
        self.assertEqual(verified["status"], "PENDING_APPROVAL")

    def test_resend_has_cooldown_and_does_not_expose_code(self):
        challenge = self._begin_login()
        previous_code = self._code(challenge["challenge_id"])
        row = self.db.get(AuthOtpChallenge, challenge["challenge_id"])
        with self.assertRaises(HTTPException) as cooldown:
            resend_login_otp(OtpResendRequest(challenge_id=row.id), make_request(), self.db)
        self.assertEqual(cooldown.exception.status_code, 429)
        row.created_at = datetime.utcnow() - timedelta(seconds=61)
        self.db.commit()
        resent = resend_login_otp(OtpResendRequest(challenge_id=row.id), make_request(), self.db)
        self.assertNotIn("otp", resent)
        self.assertNotIn("demo_otp", resent)
        self.assertNotEqual(resent["challenge_id"], row.id)
        messages = list(Path(self.mailbox.name).glob("*.txt"))
        self.assertEqual([message.name for message in messages], [f"{resent['challenge_id']}.txt"])
        with self.assertRaises(HTTPException) as superseded:
            self._verify(challenge, previous_code)
        self.assertEqual(superseded.exception.status_code, 409)
        current = {"challenge_id": resent["challenge_id"]}
        result, cookies = self._verify(current, self._code(resent["challenge_id"]))
        self.assertEqual(result["user"]["role"], "SUPER_ADMIN")
        self.assertTrue(cookies.get("shield_session"))

    def test_unknown_user_and_wrong_password_return_same_error(self):
        with self.assertRaises(HTTPException) as wrong_error:
            self._begin_login(password="WrongPassword123")
        with self.assertRaises(HTTPException) as unknown_error:
            self._begin_login(identifier="nobody@shield.test", password="WrongPassword123")
        self.assertEqual(wrong_error.exception.status_code, 401)
        self.assertEqual(wrong_error.exception.detail, unknown_error.exception.detail)

    def test_unconfigured_enterprise_identity_provider_fails_closed(self):
        with patch.dict("os.environ", {"SHIELD_IDENTITY_PROVIDER": "entra"}):
            with self.assertRaises(HTTPException) as unavailable:
                self._begin_login()
        self.assertEqual(unavailable.exception.status_code, 503)
        self.assertIn("not configured", unavailable.exception.detail)

    def test_five_failed_passwords_lock_account(self):
        for _ in range(5):
            with self.assertRaises(HTTPException) as error:
                self._begin_login(identifier="SEC-001", password="WrongPassword123")
            self.assertEqual(error.exception.status_code, 401)
        self.db.refresh(self.admin)
        self.assertIsNotNone(self.admin.locked_until)
        with self.assertRaises(HTTPException):
            self._begin_login(identifier="SEC-001", password="StrongPass123")


if __name__ == "__main__":
    unittest.main()
