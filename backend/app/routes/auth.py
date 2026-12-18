"""Authentication, managed identities, and server-side role enforcement."""
from datetime import datetime, timedelta
import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.integrations.contracts import IdentityProvider
from app.models import (
    AccessRequestOtpChallenge, AppUser, AuthEvent, AuthOtpChallenge, AuthSession,
    AuthSessionDevice, AuthThrottle, BrowserClientRegistration, ForensicSession,
    IdentityAccessRequest, IdentityEmployee, ManagedDevice,
)
from app.schemas.identity import (
    AccessRequestCreate, AccessRequestDecision, AccessRequestVerify, EmployeeCreate,
    EmployeeRoleUpdate, EmployeeStatusUpdate, LoginRequest, OtpResendRequest,
    OtpVerifyRequest, PasswordChange, PasswordReset,
)
from app.security.authorization import AuthContext, ROLE_PERMISSIONS, require_current_user, require_permission
from app.security.passwords import hash_password, verify_password
from app.security.tokens import (
    hash_session_token, keyed_hash, new_csrf_token, new_otp, new_session_token,
    otp_hash, safe_equal,
)
from app.services.otp_delivery import OtpDeliveryError, deliver_login_otp, discard_development_otp
from app.services.endpoint_detection import evaluate_auth_failure
from app.services.identity_provider import ProviderUnavailable, get_identity_provider


router = APIRouter(prefix="/api")
IDLE_SESSION_MINUTES = 30
ABSOLUTE_SESSION_HOURS = 8
OTP_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
LOCK_MINUTES = 15
_DUMMY_PASSWORD_HASH = hash_password("SHIELD-invalid-login-dummy-password")


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _event(db: Session, request: Request, event_type: str, outcome: str, reason: str, user: AppUser | None = None, employee_id: str = "") -> AuthEvent:
    event = AuthEvent(
        user_id=user.id if user else None,
        employee_id=employee_id or (user.employee_id if user else ""),
        event_type=event_type,
        outcome=outcome,
        reason_code=reason,
        ip_hash=keyed_hash(f"ip:{_ip(request)}"),
        created_at=datetime.utcnow(),
    )
    db.add(event)
    return event


def _throttle(db: Session, bucket: str, limit: int, window_minutes: int = 15) -> bool:
    """Persist a keyed rate-limit bucket; return True while blocked."""
    now = datetime.utcnow()
    key = keyed_hash(f"throttle:{bucket}")
    item = db.get(AuthThrottle, key)
    if item and item.locked_until and item.locked_until > now:
        return True
    if item is None:
        item = AuthThrottle(key_hash=key, window_started_at=now, attempts=0)
        db.add(item)
    elif now - item.window_started_at >= timedelta(minutes=window_minutes):
        item.window_started_at = now
        item.attempts = 0
        item.locked_until = None
    item.attempts += 1
    if item.attempts > limit:
        item.locked_until = now + timedelta(minutes=LOCK_MINUTES)
        db.commit()
        return True
    db.commit()
    return False


def _public_identity(user: AppUser) -> dict:
    employee = user.employee
    role = employee.assigned_role
    grants = ROLE_PERMISSIONS.get(role, set())
    return {
        "user_id": user.id,
        "employee_id": employee.employee_id,
        "full_name": employee.full_name,
        "email": employee.company_email,
        "department": employee.department,
        "designation": employee.designation,
        "role": role,
        "account_status": employee.account_status,
        "must_change_password": user.must_change_password,
        "permissions": sorted(grants),
    }


def _clear_auth_cookies(response: Response, secure: bool) -> None:
    response.delete_cookie("shield_session", path="/", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie("shield_csrf", path="/", secure=secure, httponly=False, samesite="lax")


def _set_auth_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    secure = os.getenv("SHIELD_ENV", "development").casefold() == "production"
    response.set_cookie("shield_session", session_token, max_age=IDLE_SESSION_MINUTES * 60, httponly=True, secure=secure, samesite="lax", path="/")
    response.set_cookie("shield_csrf", csrf_token, max_age=IDLE_SESSION_MINUTES * 60, httponly=False, secure=secure, samesite="lax", path="/")


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    identifier = payload.identifier.strip().casefold()
    ip = _ip(request)
    if _throttle(db, f"login-id:{identifier}", limit=10) or _throttle(db, f"login-ip:{ip}", limit=30):
        raise HTTPException(status_code=429, detail="Sign-in temporarily unavailable. Try again later.")

    try:
        identity_provider: IdentityProvider = get_identity_provider()
    except ProviderUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    user = db.scalar(select(AppUser).options(joinedload(AppUser.employee)).join(AppUser.employee).where(
        or_(func.lower(IdentityEmployee.company_email) == identifier, func.lower(IdentityEmployee.employee_id) == identifier),
    ))
    now = datetime.utcnow()
    password_ok = identity_provider.verify_password(payload.password, user.password_hash if user else _DUMMY_PASSWORD_HASH)
    if user is None or not password_ok or user.employee.account_status != "ACTIVE" or (user.locked_until and user.locked_until > now):
        if user and user.employee.account_status == "ACTIVE" and (user.locked_until is None or user.locked_until <= now):
            user.failed_login_count += 1
            if user.failed_login_count >= 5:
                user.failed_login_count = 0
                user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            auth_event = _event(db, request, "PASSWORD_CHECK", "FAILURE", "INVALID_CREDENTIALS", user)
        else:
            auth_event = _event(db, request, "PASSWORD_CHECK", "FAILURE", "INVALID_CREDENTIALS")
        db.flush()
        evaluate_auth_failure(db, auth_event)
        db.commit()
        raise HTTPException(status_code=401, detail="Email or password is incorrect, or the account cannot sign in.")

    # A valid password does not create a session. Reuse an active second-factor
    # challenge so a second tab or repeated sign-in cannot invalidate the code
    # still shown in the first tab.
    recent = db.scalar(select(AuthOtpChallenge).where(AuthOtpChallenge.user_id == user.id).order_by(AuthOtpChallenge.created_at.desc()).limit(1))
    if recent and recent.used_at is None and recent.expires_at > now and recent.attempts < OTP_MAX_ATTEMPTS:
        _event(db, request, "OTP_ISSUE", "SUCCESS", "ACTIVE_CHALLENGE_REUSED", user)
        db.commit()
        return {
            "challenge_id": recent.id,
            "delivery_method": recent.delivery_method,
            "expires_in_seconds": max(0, int((recent.expires_at - now).total_seconds())),
        }
    if _throttle(db, f"otp-send-user:{user.id}", limit=5, window_minutes=15):
        _event(db, request, "OTP_ISSUE", "BLOCKED", "RATE_LIMITED", user)
        db.commit()
        raise HTTPException(status_code=429, detail="A verification code was requested too often. Try again later.")
    for old in db.scalars(select(AuthOtpChallenge).where(AuthOtpChallenge.user_id == user.id, AuthOtpChallenge.used_at.is_(None))):
        old.used_at = now
    challenge_id = str(uuid.uuid4())
    code = new_otp()
    try:
        delivery = deliver_login_otp(user.employee.company_email, code, challenge_id)
    except OtpDeliveryError as exc:
        _event(db, request, "OTP_ISSUE", "FAILURE", "DELIVERY_FAILED", user)
        db.commit()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    db.add(AuthOtpChallenge(
        id=challenge_id, user_id=user.id, otp_hash=otp_hash(challenge_id, code),
        delivery_method=delivery.method, created_at=now, expires_at=now + timedelta(minutes=OTP_MINUTES),
    ))
    user.failed_login_count = 0
    user.locked_until = None
    _event(db, request, "OTP_ISSUE", "SUCCESS", delivery.method, user)
    db.commit()
    return {"challenge_id": challenge_id, "delivery_method": delivery.method, "expires_in_seconds": OTP_MINUTES * 60}


@router.post("/auth/verify-otp")
def verify_otp(payload: OtpVerifyRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    if _throttle(db, f"otp-verify-ip:{_ip(request)}", limit=30):
        raise HTTPException(status_code=429, detail="Verification temporarily unavailable. Try again later.")
    challenge = db.scalar(select(AuthOtpChallenge).options(joinedload(AuthOtpChallenge.user).joinedload(AppUser.employee)).where(AuthOtpChallenge.id == payload.challenge_id))
    now = datetime.utcnow()
    if challenge is None:
        _event(db, request, "OTP_CHECK", "FAILURE", "EXPIRED_OR_INVALID")
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired. Sign in again.")
    if challenge.used_at is not None:
        newer = db.scalar(select(AuthOtpChallenge.id).where(
            AuthOtpChallenge.user_id == challenge.user_id,
            AuthOtpChallenge.created_at > challenge.created_at,
        ).order_by(AuthOtpChallenge.created_at.desc()).limit(1))
        if newer:
            raise HTTPException(status_code=409, detail="A newer verification request is active. Refreshing this sign-in request.")
        _event(db, request, "OTP_CHECK", "FAILURE", "EXPIRED_OR_INVALID", challenge.user)
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired. Sign in again.")
    if challenge.expires_at <= now or challenge.attempts >= OTP_MAX_ATTEMPTS:
        if challenge.attempts >= OTP_MAX_ATTEMPTS:
            challenge.used_at = now
        _event(db, request, "OTP_CHECK", "FAILURE", "EXPIRED_OR_INVALID", challenge.user)
        db.commit()
        raise HTTPException(status_code=409, detail="This verification request expired. Refreshing the sign-in request.")
    challenge.attempts += 1
    expected = otp_hash(challenge.id, payload.otp)
    if not safe_equal(expected, challenge.otp_hash):
        if challenge.attempts >= OTP_MAX_ATTEMPTS:
            challenge.used_at = now
        _event(db, request, "OTP_CHECK", "FAILURE", "INVALID_CODE", challenge.user)
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired. Sign in again.")
    if challenge.user.employee.account_status != "ACTIVE":
        challenge.used_at = now
        _event(db, request, "OTP_CHECK", "FAILURE", "ACCOUNT_DISABLED", challenge.user)
        db.commit()
        raise HTTPException(status_code=403, detail="This account is disabled.")

    client_id = request.headers.get("x-shield-client-id", "").strip()
    try:
        uuid.UUID(client_id)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail="The browser client identifier is missing. Refresh the SHIELD page and try again.")
    client_hash = hash_session_token(client_id)
    registration = db.scalar(select(BrowserClientRegistration).options(joinedload(BrowserClientRegistration.device)).where(
        BrowserClientRegistration.fingerprint_hash == client_hash,
        BrowserClientRegistration.employee_id == challenge.user.employee_id,
    ))
    if registration is None:
        device_id = str(uuid.uuid4())
        known_admin_browser = db.scalar(select(func.count(ManagedDevice.id)).where(
            ManagedDevice.employee_id == challenge.user.employee_id,
            ManagedDevice.source_mode == "BROWSER",
        )) or 0
        is_bootstrap_admin = challenge.user.employee.assigned_role == "SUPER_ADMIN" and known_admin_browser == 0
        device = ManagedDevice(
            id=device_id, employee_id=challenge.user.employee_id,
            device_name=f"{request.headers.get('x-shield-device-name', 'SHIELD browser')[:120]} · {client_id[:8]}",
            platform="BROWSER", source_mode="BROWSER",
            status="ACTIVE" if is_bootstrap_admin else "PENDING",
        )
        registration = BrowserClientRegistration(fingerprint_hash=client_hash, employee_id=challenge.user.employee_id, device_id=device_id)
        db.add_all([device, registration])
        challenge.used_at = now
        _event(db, request, "DEVICE_ACCESS_REQUEST", "SUCCESS" if is_bootstrap_admin else "PENDING", "BOOTSTRAP_ADMIN_DEVICE" if is_bootstrap_admin else "UNKNOWN_BROWSER_DEVICE", challenge.user)
        db.commit()
        discard_development_otp(challenge.id)
        if not is_bootstrap_admin:
            return {"access_pending": True, "message": "Code verified. Ask your administrator to approve this browser under Access approvals → Device enrollment, then sign in again.", "device_status": "PENDING"}
    elif registration.device.employee_id != challenge.user.employee_id:
        challenge.used_at = now
        _event(db, request, "DEVICE_LOGIN", "FAILURE", "DEVICE_EMPLOYEE_MISMATCH", challenge.user)
        db.commit()
        discard_development_otp(challenge.id)
        raise HTTPException(status_code=403, detail="This browser device is registered to another employee.")
    elif registration.device.status != "ACTIVE" or registration.device.revoked_at is not None:
        challenge.used_at = now
        _event(db, request, "DEVICE_LOGIN", "PENDING" if registration.device.status == "PENDING" else "FAILURE", f"DEVICE_{registration.device.status}", challenge.user)
        db.commit()
        discard_development_otp(challenge.id)
        if registration.device.status == "PENDING":
            return {"access_pending": True, "message": "Code verified. Ask your administrator to approve this browser under Access approvals → Device enrollment, then sign in again.", "device_status": "PENDING"}
        raise HTTPException(status_code=403, detail="This browser device is not approved.")

    challenge.used_at = now
    user = challenge.user
    user.last_login_at = now
    registration.device.last_seen_at = now
    session_token = new_session_token()
    csrf_token = new_csrf_token()
    client_agent = request.headers.get("user-agent", "")[:1024]
    session = AuthSession(
        id=str(uuid.uuid4()), user_id=user.id, token_hash=hash_session_token(session_token),
        csrf_hash=hash_session_token(csrf_token), created_at=now, last_seen_at=now,
        expires_at=now + timedelta(minutes=IDLE_SESSION_MINUTES),
        ip_hash=keyed_hash(f"ip:{_ip(request)}"), user_agent_hash=keyed_hash(f"ua:{client_agent}"),
    )
    db.add(session)
    # SQLite enforces this FK in the running application. Flush the session row
    # before adding its device link so the FK is satisfied in one transaction.
    db.flush()
    db.add(AuthSessionDevice(session_id=session.id, device_id=registration.device_id))
    _event(db, request, "OTP_CHECK", "SUCCESS", "MFA_COMPLETE", user)
    db.commit()
    discard_development_otp(challenge.id)
    _set_auth_cookies(response, session_token, csrf_token)
    return {"user": _public_identity(user)}


@router.post("/auth/resend-otp")
def resend_login_otp(payload: OtpResendRequest, request: Request, db: Session = Depends(get_db)):
    challenge = db.scalar(select(AuthOtpChallenge).options(joinedload(AuthOtpChallenge.user).joinedload(AppUser.employee)).where(AuthOtpChallenge.id == payload.challenge_id))
    if challenge is None or challenge.used_at is not None or challenge.expires_at <= datetime.utcnow():
        raise HTTPException(status_code=400, detail="The verification request is no longer active. Sign in again.")
    user = challenge.user
    if user.employee.account_status != "ACTIVE":
        raise HTTPException(status_code=403, detail="This account is disabled.")
    if _throttle(db, f"otp-resend-user:{user.id}", limit=5, window_minutes=15):
        raise HTTPException(status_code=429, detail="Verification codes were requested too often. Try again later.")
    latest = db.scalar(select(AuthOtpChallenge).where(AuthOtpChallenge.user_id == user.id).order_by(AuthOtpChallenge.created_at.desc()).limit(1))
    now = datetime.utcnow()
    if latest and now - latest.created_at < timedelta(seconds=60):
        raise HTTPException(status_code=429, detail="Wait 60 seconds before requesting another verification code.")
    for old in db.scalars(select(AuthOtpChallenge).where(AuthOtpChallenge.user_id == user.id, AuthOtpChallenge.used_at.is_(None))):
        old.used_at = now
    new_id, code = str(uuid.uuid4()), new_otp()
    try:
        delivery = deliver_login_otp(user.employee.company_email, code, new_id)
    except OtpDeliveryError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    db.add(AuthOtpChallenge(
        id=new_id, user_id=user.id, otp_hash=otp_hash(new_id, code), delivery_method=delivery.method,
        created_at=now, expires_at=now + timedelta(minutes=OTP_MINUTES),
    ))
    _event(db, request, "OTP_RESEND", "SUCCESS", delivery.method, user)
    db.commit()
    return {"challenge_id": new_id, "delivery_method": delivery.method, "expires_in_seconds": OTP_MINUTES * 60}


@router.post("/auth/access-requests", status_code=status.HTTP_202_ACCEPTED)
def create_access_request(payload: AccessRequestCreate, request: Request, db: Session = Depends(get_db)):
    if _throttle(db, f"access-request-ip:{_ip(request)}", limit=8, window_minutes=60) or _throttle(db, f"access-request-email:{payload.company_email}", limit=3, window_minutes=60):
        raise HTTPException(status_code=429, detail="Access requests are temporarily limited. Try again later.")
    existing_employee = db.scalar(select(IdentityEmployee.employee_id).where(or_(
        func.lower(IdentityEmployee.employee_id) == payload.employee_id.casefold(),
        func.lower(IdentityEmployee.company_email) == payload.company_email,
    )).limit(1))
    pending = db.scalar(select(IdentityAccessRequest.id).where(
        or_(func.lower(IdentityAccessRequest.employee_id) == payload.employee_id.casefold(),
            func.lower(IdentityAccessRequest.company_email) == payload.company_email),
        IdentityAccessRequest.status.in_(["OTP_PENDING", "PENDING_APPROVAL"]),
    ).limit(1))
    if existing_employee or pending:
        raise HTTPException(status_code=409, detail="An account or access request already exists. Contact a SHIELD administrator.")

    access_request = IdentityAccessRequest(
        id=str(uuid.uuid4()), employee_id=payload.employee_id, full_name=payload.full_name,
        company_email=payload.company_email, department=payload.department,
        password_hash=hash_password(payload.password), status="OTP_PENDING",
    )
    db.add(access_request)
    db.flush()
    now, challenge_id, code = datetime.utcnow(), str(uuid.uuid4()), new_otp()
    try:
        delivery = deliver_login_otp(payload.company_email, code, challenge_id)
    except OtpDeliveryError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    db.add(AccessRequestOtpChallenge(
        id=challenge_id, request_id=access_request.id, otp_hash=otp_hash(challenge_id, code),
        created_at=now, expires_at=now + timedelta(minutes=OTP_MINUTES),
    ))
    db.commit()
    return {"request_id": access_request.id, "challenge_id": challenge_id, "delivery_method": delivery.method, "expires_in_seconds": OTP_MINUTES * 60}


@router.post("/auth/access-requests/resend-otp")
def resend_access_request_otp(request_id: str, request: Request, db: Session = Depends(get_db)):
    access_request = db.get(IdentityAccessRequest, request_id)
    if access_request is None or access_request.status != "OTP_PENDING":
        raise HTTPException(status_code=400, detail="The access request is no longer active.")
    if _throttle(db, f"access-otp-resend:{request_id}", limit=5, window_minutes=15):
        raise HTTPException(status_code=429, detail="Verification codes were requested too often. Try again later.")
    latest = db.scalar(select(AccessRequestOtpChallenge).where(AccessRequestOtpChallenge.request_id == request_id).order_by(AccessRequestOtpChallenge.created_at.desc()).limit(1))
    now = datetime.utcnow()
    if latest and now - latest.created_at < timedelta(seconds=60):
        raise HTTPException(status_code=429, detail="Wait 60 seconds before requesting another verification code.")
    for old in db.scalars(select(AccessRequestOtpChallenge).where(AccessRequestOtpChallenge.request_id == request_id, AccessRequestOtpChallenge.used_at.is_(None))):
        old.used_at = now
    challenge_id, code = str(uuid.uuid4()), new_otp()
    try:
        delivery = deliver_login_otp(access_request.company_email, code, challenge_id)
    except OtpDeliveryError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    db.add(AccessRequestOtpChallenge(
        id=challenge_id, request_id=request_id, otp_hash=otp_hash(challenge_id, code),
        created_at=now, expires_at=now + timedelta(minutes=OTP_MINUTES),
    ))
    db.commit()
    return {"request_id": request_id, "challenge_id": challenge_id, "delivery_method": delivery.method, "expires_in_seconds": OTP_MINUTES * 60}


@router.post("/auth/access-requests/verify")
def verify_access_request_otp(payload: AccessRequestVerify, request: Request, db: Session = Depends(get_db)):
    if _throttle(db, f"access-otp-verify-ip:{_ip(request)}", limit=30):
        raise HTTPException(status_code=429, detail="Verification temporarily unavailable. Try again later.")
    access_request = db.get(IdentityAccessRequest, payload.request_id)
    challenge = db.scalar(select(AccessRequestOtpChallenge).where(
        AccessRequestOtpChallenge.request_id == payload.request_id,
    ).order_by(AccessRequestOtpChallenge.created_at.desc()).limit(1))
    now = datetime.utcnow()
    if access_request is None or access_request.status != "OTP_PENDING" or challenge is None or challenge.used_at is not None or challenge.expires_at <= now or challenge.attempts >= OTP_MAX_ATTEMPTS:
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired. Start the access request again.")
    challenge.attempts += 1
    if not safe_equal(otp_hash(challenge.id, payload.otp), challenge.otp_hash):
        if challenge.attempts >= OTP_MAX_ATTEMPTS:
            challenge.used_at = now
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    challenge.used_at = now
    access_request.status = "PENDING_APPROVAL"
    access_request.verified_at = now
    db.add(AuthEvent(
        employee_id=access_request.employee_id, event_type="ACCESS_REQUEST_VERIFY",
        outcome="SUCCESS", reason_code="EMAIL_OTP_VERIFIED", ip_hash=keyed_hash(f"ip:{_ip(request)}"),
    ))
    db.commit()
    discard_development_otp(challenge.id)
    return {"status": "PENDING_APPROVAL", "message": "Email verified. A SHIELD administrator must approve this access request."}


@router.get("/auth/me")
def current_identity(context: AuthContext = Depends(require_current_user)):
    return {"user": _public_identity(context.user)}


@router.post("/auth/logout")
def logout(request: Request, response: Response, context: AuthContext = Depends(require_current_user), db: Session = Depends(get_db)):
    context.session.revoked_at = datetime.utcnow()
    _event(db, request, "LOGOUT", "SUCCESS", "USER_REQUEST", context.user)
    db.commit()
    secure = os.getenv("SHIELD_ENV", "development").casefold() == "production"
    _clear_auth_cookies(response, secure)
    return {"ok": True}


@router.post("/auth/change-password")
def change_password(payload: PasswordChange, request: Request, response: Response, context: AuthContext = Depends(require_current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, context.user.password_hash):
        _event(db, request, "PASSWORD_CHANGE", "FAILURE", "CURRENT_PASSWORD_INVALID", context.user)
        db.commit()
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if safe_equal(payload.current_password, payload.new_password):
        raise HTTPException(status_code=400, detail="Choose a new password different from the current password.")
    context.user.password_hash = hash_password(payload.new_password)
    context.user.must_change_password = False
    # Revoke every active session so a password change immediately rotates credentials.
    now = datetime.utcnow()
    db.query(AuthSession).filter(AuthSession.user_id == context.user.id, AuthSession.revoked_at.is_(None)).update({AuthSession.revoked_at: now}, synchronize_session=False)
    _event(db, request, "PASSWORD_CHANGE", "SUCCESS", "USER_CHANGED", context.user)
    db.commit()
    secure = os.getenv("SHIELD_ENV", "development").casefold() == "production"
    _clear_auth_cookies(response, secure)
    return {"ok": True, "reauthenticate": True}


@router.get("/employee/me")
def employee_self(context: AuthContext = Depends(require_current_user)):
    return {"user": _public_identity(context.user), "devices": [
        {"id": row.id, "device_name": row.device_name, "platform": row.platform, "status": row.status, "source_mode": row.source_mode, "last_seen_at": row.last_seen_at.isoformat() + "Z" if row.last_seen_at else None}
        for row in context.employee.devices
    ]}


@router.get("/admin/employees")
def list_employees(search: str = "", limit: int = 200, offset: int = 0, _actor: AuthContext = Depends(require_permission("identity:read")), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    stmt = select(IdentityEmployee).options(joinedload(IdentityEmployee.user)).order_by(IdentityEmployee.employee_id)
    count_stmt = select(func.count(IdentityEmployee.employee_id))
    if search.strip():
        pattern = f"%{search.strip()}%"
        predicate = or_(IdentityEmployee.employee_id.ilike(pattern), IdentityEmployee.full_name.ilike(pattern), IdentityEmployee.company_email.ilike(pattern), IdentityEmployee.department.ilike(pattern))
        stmt, count_stmt = stmt.where(predicate), count_stmt.where(predicate)
    items = [{
        "employee_id": row.employee_id, "full_name": row.full_name, "company_email": row.company_email,
        "department": row.department, "designation": row.designation, "account_status": row.account_status,
        "assigned_role": row.assigned_role, "created_at": row.created_at.isoformat() + "Z",
        "last_login_at": row.user.last_login_at.isoformat() + "Z" if row.user and row.user.last_login_at else None,
    } for row in db.scalars(stmt.offset(offset).limit(limit))]
    return {"items": items, "total": db.scalar(count_stmt) or 0, "limit": limit, "offset": offset}


@router.post("/admin/employees", status_code=status.HTTP_201_CREATED)
def create_employee(payload: EmployeeCreate, request: Request, actor: AuthContext = Depends(require_permission("identity:write")), db: Session = Depends(get_db)):
    if payload.assigned_role == "SUPER_ADMIN" and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can create another super admin.")
    if payload.assigned_role == "SECURITY_ADMIN" and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can assign the security admin role.")
    employee = IdentityEmployee(
        employee_id=payload.employee_id, full_name=payload.full_name, company_email=payload.company_email,
        department=payload.department, designation=payload.designation, assigned_role=payload.assigned_role,
    )
    user = AppUser(id=str(uuid.uuid4()), employee=employee, password_hash=hash_password(payload.temporary_password), must_change_password=True)
    db.add(user)
    _event(db, request, "IDENTITY_CREATE", "SUCCESS", f"ROLE_{payload.assigned_role}", actor.user, employee.employee_id)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Employee ID or company email already exists.") from exc
    return {"employee": {"employee_id": employee.employee_id, "full_name": employee.full_name, "company_email": employee.company_email, "assigned_role": employee.assigned_role, "account_status": employee.account_status}, "temporary_password_change_required": True}


@router.patch("/admin/employees/{employee_id}/status")
def set_employee_status(employee_id: str, payload: EmployeeStatusUpdate, request: Request, actor: AuthContext = Depends(require_permission("identity:write")), db: Session = Depends(get_db)):
    employee = db.get(IdentityEmployee, employee_id)
    if employee is None:
        raise HTTPException(status_code=404, detail="Employee not found.")
    if employee.employee_id == actor.employee.employee_id and payload.account_status != "ACTIVE":
        raise HTTPException(status_code=400, detail="You cannot suspend your own account.")
    if employee.assigned_role in {"SUPER_ADMIN", "SECURITY_ADMIN"} and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can change this account's status.")
    if employee.assigned_role == "SUPER_ADMIN" and payload.account_status != "ACTIVE":
        remaining = db.scalar(select(func.count(IdentityEmployee.employee_id)).where(IdentityEmployee.assigned_role == "SUPER_ADMIN", IdentityEmployee.account_status == "ACTIVE")) or 0
        if remaining <= 1:
            raise HTTPException(status_code=400, detail="At least one active super admin must remain.")
    employee.account_status = payload.account_status
    if payload.account_status != "ACTIVE" and employee.user:
        now = datetime.utcnow()
        db.query(AuthSession).filter(AuthSession.user_id == employee.user.id, AuthSession.revoked_at.is_(None)).update({AuthSession.revoked_at: now}, synchronize_session=False)
        for device in employee.devices:
            if device.status == "ACTIVE":
                device.status = "SUSPENDED"
                if device.source_mode == "WINDOWS_AGENT":
                    device.token_hash = None
            for forensic_session in db.scalars(select(ForensicSession).where(ForensicSession.device_id == device.id, ForensicSession.status == "ACTIVE")):
                if forensic_session.status == "ACTIVE":
                    forensic_session.status = "ENDED"
                    forensic_session.ended_at = now
    elif payload.account_status == "ACTIVE":
        # Re-enabling an employee never silently re-enables old devices or credentials.
        for device in employee.devices:
            if device.status == "SUSPENDED":
                device.status = "PENDING"
                device.revoked_at = None
    _event(db, request, "IDENTITY_STATUS", "SUCCESS", payload.account_status, actor.user, employee.employee_id)
    db.commit()
    return {"employee_id": employee.employee_id, "account_status": employee.account_status}


@router.patch("/admin/employees/{employee_id}/role")
def set_employee_role(employee_id: str, payload: EmployeeRoleUpdate, request: Request, actor: AuthContext = Depends(require_permission("identity:write")), db: Session = Depends(get_db)):
    employee = db.get(IdentityEmployee, employee_id)
    if employee is None:
        raise HTTPException(status_code=404, detail="Employee not found.")
    if employee.employee_id == actor.employee.employee_id:
        raise HTTPException(status_code=400, detail="You cannot change your own role.")
    if employee.assigned_role in {"SUPER_ADMIN", "SECURITY_ADMIN"} and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can change this account's role.")
    if payload.assigned_role in {"SUPER_ADMIN", "SECURITY_ADMIN"} and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can assign this role.")
    if employee.assigned_role == "SUPER_ADMIN" and payload.assigned_role != "SUPER_ADMIN":
        remaining = db.scalar(select(func.count(IdentityEmployee.employee_id)).where(IdentityEmployee.assigned_role == "SUPER_ADMIN", IdentityEmployee.account_status == "ACTIVE")) or 0
        if remaining <= 1:
            raise HTTPException(status_code=400, detail="At least one active super admin must remain.")
    previous = employee.assigned_role
    employee.assigned_role = payload.assigned_role
    _event(db, request, "IDENTITY_ROLE", "SUCCESS", f"{previous}_TO_{payload.assigned_role}", actor.user, employee.employee_id)
    db.commit()
    return {"employee_id": employee.employee_id, "assigned_role": employee.assigned_role}


@router.post("/admin/employees/{employee_id}/password-reset")
def reset_employee_password(employee_id: str, payload: PasswordReset, request: Request, actor: AuthContext = Depends(require_permission("identity:write")), db: Session = Depends(get_db)):
    employee = db.get(IdentityEmployee, employee_id)
    if employee is None or employee.user is None:
        raise HTTPException(status_code=404, detail="Employee account not found.")
    if employee.assigned_role in {"SUPER_ADMIN", "SECURITY_ADMIN"} and actor.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only a super admin can reset this account.")
    employee.user.password_hash = hash_password(payload.temporary_password)
    employee.user.must_change_password = True
    employee.user.failed_login_count = 0
    employee.user.locked_until = None
    db.query(AuthSession).filter(AuthSession.user_id == employee.user.id, AuthSession.revoked_at.is_(None)).update({AuthSession.revoked_at: datetime.utcnow()}, synchronize_session=False)
    _event(db, request, "PASSWORD_RESET", "SUCCESS", "ADMIN_RESET", actor.user, employee.employee_id)
    db.commit()
    return {"employee_id": employee_id, "temporary_password_change_required": True}


@router.get("/admin/auth-events")
def list_auth_events(limit: int = 100, offset: int = 0, _actor: AuthContext = Depends(require_permission("auth:events:read")), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    rows = list(db.scalars(select(AuthEvent).order_by(AuthEvent.created_at.desc(), AuthEvent.id.desc()).offset(offset).limit(limit)))
    return {"items": [{"id": row.id, "employee_id": row.employee_id, "event_type": row.event_type, "outcome": row.outcome, "reason_code": row.reason_code, "created_at": row.created_at.isoformat() + "Z"} for row in rows]}


@router.get("/admin/access-requests")
def list_access_requests(status_filter: str = "", limit: int = 100, offset: int = 0, _actor: AuthContext = Depends(require_permission("identity:requests:manage")), db: Session = Depends(get_db)):
    statement = select(IdentityAccessRequest).order_by(IdentityAccessRequest.submitted_at.desc())
    count_statement = select(func.count(IdentityAccessRequest.id))
    if status_filter.strip():
        statement = statement.where(IdentityAccessRequest.status == status_filter.strip().upper())
        count_statement = count_statement.where(IdentityAccessRequest.status == status_filter.strip().upper())
    items = list(db.scalars(statement.offset(max(0, offset)).limit(max(1, min(limit, 500)))))
    return {"items": [{
        "id": row.id, "employee_id": row.employee_id, "full_name": row.full_name,
        "company_email": row.company_email, "department": row.department,
        "status": row.status, "submitted_at": row.submitted_at.isoformat() + "Z",
        "verified_at": row.verified_at.isoformat() + "Z" if row.verified_at else None,
        "reviewed_at": row.reviewed_at.isoformat() + "Z" if row.reviewed_at else None,
        "reviewed_by_employee_id": row.reviewed_by_employee_id, "decision_reason": row.decision_reason,
    } for row in items], "total": db.scalar(count_statement) or 0}


@router.patch("/admin/access-requests/{request_id}")
def decide_access_request(request_id: str, payload: AccessRequestDecision, request: Request, actor: AuthContext = Depends(require_permission("identity:requests:manage")), db: Session = Depends(get_db)):
    access_request = db.get(IdentityAccessRequest, request_id)
    if access_request is None:
        raise HTTPException(status_code=404, detail="Access request not found.")
    if access_request.status != "PENDING_APPROVAL":
        raise HTTPException(status_code=409, detail="Only an email-verified pending request can be decided.")
    now = datetime.utcnow()
    if payload.decision == "APPROVED":
        duplicate = db.scalar(select(IdentityEmployee.employee_id).where(or_(
            func.lower(IdentityEmployee.employee_id) == access_request.employee_id.casefold(),
            func.lower(IdentityEmployee.company_email) == access_request.company_email,
        )).limit(1))
        if duplicate:
            raise HTTPException(status_code=409, detail="An employee with that ID or email already exists. Reject this request and contact the requester.")
        employee = IdentityEmployee(
            employee_id=access_request.employee_id, full_name=access_request.full_name,
            company_email=access_request.company_email, department=access_request.department,
            designation="", assigned_role="EMPLOYEE", account_status="ACTIVE",
        )
        db.add(AppUser(id=str(uuid.uuid4()), employee=employee, password_hash=access_request.password_hash))
        access_request.status = "APPROVED"
        event_type, reason = "ACCESS_REQUEST_APPROVE", payload.reason.strip() or "ADMIN_APPROVED"
    else:
        access_request.status = "REJECTED"
        event_type, reason = "ACCESS_REQUEST_REJECT", payload.reason.strip() or "ADMIN_REJECTED"
    access_request.reviewed_at = now
    access_request.reviewed_by_employee_id = actor.employee.employee_id
    access_request.decision_reason = reason
    _event(db, request, event_type, "SUCCESS", reason, actor.user, access_request.employee_id)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="The employee identity conflicts with an existing account.") from exc
    return {"request_id": access_request.id, "status": access_request.status}


@router.get("/admin/sessions")
def list_active_sessions(_actor: AuthContext = Depends(require_permission("auth:sessions:manage")), db: Session = Depends(get_db)):
    now = datetime.utcnow()
    rows = list(db.scalars(select(AuthSession).options(joinedload(AuthSession.user).joinedload(AppUser.employee)).where(
        AuthSession.revoked_at.is_(None), AuthSession.expires_at > now,
    ).order_by(AuthSession.last_seen_at.desc()).limit(500)))
    items = []
    for row in rows:
        link = db.get(AuthSessionDevice, row.id)
        device = db.get(ManagedDevice, link.device_id) if link else None
        items.append({
            "id": row.id, "employee_id": row.user.employee_id, "employee_name": row.user.employee.full_name,
            "device_id": device.id if device else None, "device_name": device.device_name if device else "Unknown device",
            "created_at": row.created_at.isoformat() + "Z", "last_seen_at": row.last_seen_at.isoformat() + "Z",
            "expires_at": row.expires_at.isoformat() + "Z",
        })
    return {"items": items, "total": len(items)}


@router.post("/admin/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request, actor: AuthContext = Depends(require_permission("auth:sessions:manage")), db: Session = Depends(get_db)):
    session = db.get(AuthSession, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    if session.revoked_at is None:
        session.revoked_at = datetime.utcnow()
        _event(db, request, "SESSION_REVOKE", "SUCCESS", "ADMIN_REVOKED", actor.user, session.user.employee_id)
        db.commit()
    return {"session_id": session.id, "revoked": True}
