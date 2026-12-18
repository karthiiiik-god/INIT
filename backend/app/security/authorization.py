"""Least-privilege SHIELD role and permission definitions."""
from datetime import datetime, timedelta

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import AppUser, AuthSession, AuthSessionDevice, IdentityEmployee, ManagedDevice
from app.security.tokens import hash_session_token, safe_equal


ROLE_PERMISSIONS = {
    "SUPER_ADMIN": {"*"},
    "SECURITY_ADMIN": {
        "identity:read", "identity:write", "identity:requests:manage", "auth:events:read", "auth:sessions:manage", "device:manage",
        "activity:read", "activity:upload", "incident:read", "incident:manage",
        "email:read", "email:upload", "email:manage", "email:investigate", "dashboard:read",
        "endpoint:read", "endpoint:ingest:admin", "endpoint:simulate", "forensics:integrity:read", "sharing:read", "sharing:manage",
        "sharing:simulate", "security:alerts:manage", "timeline:read",
    },
    "INVESTIGATOR": {
        "activity:read", "activity:upload", "incident:read", "incident:manage",
        "email:read", "email:upload", "email:investigate", "dashboard:read", "endpoint:read",
        "endpoint:simulate", "forensics:integrity:read", "sharing:read", "sharing:simulate", "security:alerts:manage", "timeline:read",
    },
    "HR": {"identity:read"},
    "FINANCE": {"sharing:finance:read"},
    "EMPLOYEE": {"identity:self", "session:self"},
}


class AuthContext:
    def __init__(self, user: AppUser, employee: IdentityEmployee, session: AuthSession):
        self.user = user
        self.employee = employee
        self.session = session
        self.role = employee.assigned_role


def require_current_user(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    token = request.cookies.get("shield_session", "")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    session = db.scalar(select(AuthSession).options(
        joinedload(AuthSession.user).joinedload(AppUser.employee),
    ).where(AuthSession.token_hash == hash_session_token(token)))
    now = datetime.utcnow()
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Sign in again.")
    device_link = db.get(AuthSessionDevice, session.id)
    device = db.get(ManagedDevice, device_link.device_id) if device_link else None
    if device is None or device.status != "ACTIVE" or device.revoked_at is not None:
        session.revoked_at = now
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="This device is not approved. Request administrator approval and sign in again.")
    if (now - session.last_seen_at).total_seconds() > 30 * 60:
        session.revoked_at = now
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Sign in again.")
    employee = session.user.employee
    if employee is None or employee.account_status != "ACTIVE":
        session.revoked_at = now
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account is disabled.")
    if session.user.must_change_password and request.url.path not in {"/api/auth/me", "/api/auth/change-password", "/api/auth/logout"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Change the temporary password before continuing.")

    if request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        csrf_cookie = request.cookies.get("shield_csrf", "")
        csrf_header = request.headers.get("x-csrf-token", "")
        if not csrf_cookie or not csrf_header or not safe_equal(csrf_cookie, csrf_header) or not safe_equal(hash_session_token(csrf_cookie), session.csrf_hash):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed.")

    # Touch no more than once per minute to keep the session table writes bounded.
    if (now - session.last_seen_at).total_seconds() >= 60:
        session.last_seen_at = now
        session.expires_at = min(session.created_at + timedelta(hours=8), now + timedelta(minutes=30))
        db.commit()
    return AuthContext(session.user, employee, session)


def require_roles(*roles: str):
    allowed = {role.upper() for role in roles}

    def dependency(context: AuthContext = Depends(require_current_user)) -> AuthContext:
        if context.role not in allowed and context.role != "SUPER_ADMIN":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Your role cannot access this resource.")
        return context

    return dependency


def require_permission(permission: str):
    def dependency(context: AuthContext = Depends(require_current_user)) -> AuthContext:
        grants = ROLE_PERMISSIONS.get(context.role, set())
        if "*" not in grants and permission not in grants:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Your role cannot access this resource.")
        return context

    return dependency


def require_any_permission(*permissions: str):
    required = set(permissions)

    def dependency(context: AuthContext = Depends(require_current_user)) -> AuthContext:
        grants = ROLE_PERMISSIONS.get(context.role, set())
        if "*" not in grants and not grants.intersection(required):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Your role cannot access this resource.")
        return context

    return dependency
