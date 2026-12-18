from dataclasses import dataclass
import os
from pathlib import Path


@dataclass(frozen=True)
class AgentConfig:
    api_url: str
    device_id: str
    employee_id: str
    device_token: str
    watch_paths: tuple[Path, ...]
    process_allowlist: frozenset[str]
    network_process_allowlist: frozenset[str] = frozenset()
    poll_seconds: int = 10
    spool_path: Path | None = None


def load_config() -> AgentConfig:
    api_url = os.getenv("SHIELD_API_URL", "").strip().rstrip("/")
    device_id = os.getenv("SHIELD_DEVICE_ID", "").strip()
    employee_id = os.getenv("SHIELD_EMPLOYEE_ID", "").strip()
    device_token = os.getenv("SHIELD_DEVICE_TOKEN", "")
    if not api_url or not device_id or not employee_id or not device_token:
        raise ValueError("Set SHIELD_API_URL, SHIELD_DEVICE_ID, SHIELD_EMPLOYEE_ID, and SHIELD_DEVICE_TOKEN.")
    if not api_url.startswith("https://") and not (api_url.startswith("http://127.0.0.1") or api_url.startswith("http://localhost")):
        raise ValueError("Use HTTPS for remote SHIELD APIs. Plain HTTP is allowed only for local prototype testing.")
    paths = tuple(Path(item.strip()).expanduser().resolve() for item in os.getenv("SHIELD_WATCH_PATHS", "").split(";") if item.strip())
    if not paths or any(not path.exists() or not path.is_dir() for path in paths):
        raise ValueError("SHIELD_WATCH_PATHS must list one or more existing folders separated by semicolons.")
    process_allowlist = frozenset(item.strip().casefold() for item in os.getenv("SHIELD_PROCESS_ALLOWLIST", "7z.exe,robocopy.exe").split(",") if item.strip())
    network_allowlist = frozenset(item.strip().casefold() for item in os.getenv("SHIELD_NETWORK_PROCESS_ALLOWLIST", "").split(",") if item.strip())
    spool_path = Path(os.getenv("SHIELD_AGENT_SPOOL_PATH", "")).expanduser().resolve() if os.getenv("SHIELD_AGENT_SPOOL_PATH", "").strip() else None
    return AgentConfig(
        api_url=api_url, device_id=device_id, employee_id=employee_id, device_token=device_token,
        watch_paths=paths, process_allowlist=process_allowlist, network_process_allowlist=network_allowlist,
        spool_path=spool_path,
    )
