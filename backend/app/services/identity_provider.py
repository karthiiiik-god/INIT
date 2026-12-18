"""Explicit identity provider selection; unsupported enterprise modes fail closed."""
import os

from app.integrations.contracts import IdentityProvider
from app.security.passwords import verify_password


class ProviderUnavailable(RuntimeError):
    pass


class PrototypeIdentityProvider:
    provider_name = "SHIELD_PROTOTYPE"

    def verify_password(self, submitted_password: str, local_password_hash: str) -> bool:
        return verify_password(submitted_password, local_password_hash)


def get_identity_provider() -> IdentityProvider:
    configured = os.getenv("SHIELD_IDENTITY_PROVIDER", "prototype").strip().casefold()
    if configured == "prototype":
        return PrototypeIdentityProvider()
    if configured in {"ad", "active_directory", "entra", "microsoft_entra"}:
        raise ProviderUnavailable(f"The {configured} identity adapter is an integration interface only and is not configured.")
    raise ProviderUnavailable("SHIELD_IDENTITY_PROVIDER must be prototype or a configured enterprise adapter.")
