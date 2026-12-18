from dataclasses import dataclass
from typing import Protocol


class IdentityProvider(Protocol):
    """Credential-check boundary. External identity providers must return verified claims."""
    provider_name: str

    def verify_password(self, submitted_password: str, local_password_hash: str) -> bool: ...


class EventSourceConnector(Protocol):
    """Adapter boundary for a trusted source that yields normalized event dictionaries."""
    source_name: str

    def collect(self) -> list[dict]: ...


class FileSharingConnector(Protocol):
    """Adapter boundary for supported, authorized sharing audit sources."""
    source_name: str

    def collect_shares(self) -> list[dict]: ...


@dataclass(frozen=True)
class IntegrationStatus:
    name: str
    state: str
    data_mode: str
    detail: str
