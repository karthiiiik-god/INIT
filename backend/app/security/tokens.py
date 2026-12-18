"""Opaque token generation and keyed hashes for sessions and short OTPs."""
import hashlib
import hmac
import os
import secrets
from pathlib import Path


def _load_development_secret(path: Path | None = None) -> str:
    """Keep local OTP/session hashes stable across the development reloader."""
    secret_path = path or Path(os.getenv("SHIELD_DEV_SECRET_FILE", "").strip() or Path(__file__).resolve().parents[2] / ".dev_auth_secret")
    secret_path = secret_path.expanduser().resolve()
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with secret_path.open("x", encoding="utf-8") as secret_file:
            value = secrets.token_urlsafe(48)
            secret_file.write(value)
    except FileExistsError:
        value = secret_path.read_text(encoding="utf-8").strip()
    if len(value) < 32:
        raise RuntimeError(f"The development secret file is empty or invalid: {secret_path}")
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        # Windows permissions are inherited from the parent directory ACL.
        pass
    return value


_configured_secret = os.getenv("SHIELD_AUTH_SECRET")
if not _configured_secret and os.getenv("SHIELD_ENV", "development").casefold() != "production":
    _configured_secret = _load_development_secret()


def _key() -> bytes:
    if not _configured_secret:
        raise RuntimeError("SHIELD_AUTH_SECRET must be configured outside development mode.")
    return _configured_secret.encode("utf-8")


def new_session_token() -> str:
    return secrets.token_urlsafe(48)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def new_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def keyed_hash(value: str) -> str:
    return hmac.new(_key(), value.encode("utf-8"), hashlib.sha256).hexdigest()


def otp_hash(challenge_id: str, otp: str) -> str:
    return keyed_hash(f"otp:{challenge_id}:{otp}")


def safe_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)
