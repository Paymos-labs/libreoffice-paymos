"""Safe local user-profile configuration storage for paymos-libreoffice.

Security invariants:
- Stores ONLY non-secret profile settings in the user's private OS config directory
  (``api_key`` ``pk_*``, ``project_id`` ``prj_*``, ``base_url``, ``default_currency``,
  ``default_network``).
- NEVER persists ``api_secret``, ``webhook_secret``, or Payout ``rk_*`` keys to disk,
  ``.ods`` spreadsheets, ``.odt`` Writer files, or LibreOffice document properties.
- Rejects symlinked config directories and config files via ``os.lstat`` / ``O_NOFOLLOW``,
  caps config file reads at 64 KiB, and writes atomically with ``0o600`` permissions
  via ``os.fchmod`` + ``os.fsync`` + ``os.replace`` (no post-rename ``chmod`` TOCTOU).
- Runtime signing secrets are supplied ONLY via process-memory session storage
  (:class:`SessionSecretStore`) or OS environment variables
  (``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``, ``PAYMOS_WEBHOOK_SECRET``).
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from .client import normalize_base_url, validate_payment_api_key, validate_payment_api_secret
from .constants import (
    PAYMOS_API_BASE_URL,
    is_deposit_network,
    is_supported_currency,
)
from .errors import PaymosConfigurationError, reject_json_constant

CONFIG_DIR_NAME = "paymos-libreoffice"
CONFIG_FILE_NAME = "config.json"
MAX_CONFIG_FILE_BYTES = 65_536

_PROJECT_ID_RE = re.compile(r"^prj_[A-Za-z0-9_-]{1,128}$", re.ASCII)
_FORBIDDEN_PROJECT_PREFIX_RE = re.compile(r"^(?:sk|rk|rs|pk|whsec)_", re.IGNORECASE | re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_PERSISTED_KEYS = frozenset(
    {"api_key", "project_id", "base_url", "default_currency", "default_network"}
)
_FORBIDDEN_PERSISTED_KEYS = frozenset(
    {
        "api_secret",
        "secret",
        "payout_api_key",
        "payout_api_secret",
        "webhook_secret",
        "signing_secret",
    }
)


def validate_project_id(value: Any) -> str:
    """Validate an optional Paymos project_id (empty string or canonical prj_* identifier).

    Rejects non-strings (other than None), whitespace, control characters, non-ASCII,
    and any secret/key prefix (sk_*, rk_*, rs_*, pk_*, whsec_*) so secrets can never
    be persisted into config.json through the project_id field.
    """
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        raise PaymosConfigurationError("project_id must be a string (e.g. 'prj_...') or empty.")
    if value != value.strip() or any(ch.isspace() for ch in value) or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(
            "project_id must not contain whitespace or control characters."
        )
    if _FORBIDDEN_PROJECT_PREFIX_RE.match(value):
        raise PaymosConfigurationError(
            "project_id must be a Paymos project ID ('prj_*'), never an API key or secret."
        )
    if not _PROJECT_ID_RE.fullmatch(value):
        raise PaymosConfigurationError(
            "project_id must start with 'prj_' followed by 1 to 128 ASCII letters, digits, '_' or '-'."
        )
    return value


def validate_webhook_secret(value: Any) -> str:
    """Validate a Paymos webhook signing secret held in session RAM."""
    if not isinstance(value, str) or not value.strip() or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(
            "webhook_secret must be a non-empty UTF-8 string without control characters."
        )
    cleaned = value.strip()
    try:
        cleaned.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PaymosConfigurationError("webhook_secret must be valid UTF-8.") from exc
    return cleaned


def _reject_if_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PaymosConfigurationError(f"Refusing to access symlinked {label}: {path.name}")


@dataclass(frozen=True)
class PaymosExtensionConfig:
    """Non-secret user profile settings persisted on disk (never contains api_secret)."""

    api_key: str = ""
    project_id: str = ""
    base_url: str = PAYMOS_API_BASE_URL
    default_currency: str = "USD"
    default_network: str = ""

    def to_persisted_dict(self) -> dict[str, str]:
        return {
            "api_key": self.api_key,
            "project_id": self.project_id,
            "base_url": self.base_url,
            "default_currency": self.default_currency,
            "default_network": self.default_network,
        }


class SessionSecretStore:
    """Process-memory-only holder for Paymos API & webhook secrets (never written to disk)."""

    def __init__(self) -> None:
        self._api_secret: Optional[str] = None
        self._webhook_secret: Optional[str] = None

    def set_api_secret(self, api_secret: str, *, expected_env: Optional[str] = None) -> None:
        if expected_env is not None:
            clean = validate_payment_api_secret(api_secret, expected_env)
        else:
            if not isinstance(api_secret, str) or not api_secret.strip():
                raise PaymosConfigurationError("api_secret must be a non-empty string.")
            clean = api_secret
            if clean.startswith("sk_live_"):
                validate_payment_api_secret(clean, "live")
            elif clean.startswith("sk_test_"):
                validate_payment_api_secret(clean, "test")
            else:
                raise PaymosConfigurationError(
                    "api_secret must start with 'sk_test_' or 'sk_live_'."
                )
        self._api_secret = clean

    def get_api_secret(self) -> Optional[str]:
        return self._api_secret

    def set_webhook_secret(self, webhook_secret: str) -> None:
        self._webhook_secret = validate_webhook_secret(webhook_secret)

    def get_webhook_secret(self) -> Optional[str]:
        return self._webhook_secret

    def clear(self) -> None:
        self._api_secret = None
        self._webhook_secret = None

    def __repr__(self) -> str:
        return (
            f"SessionSecretStore(has_api_secret={self._api_secret is not None!r}, "
            f"has_webhook_secret={self._webhook_secret is not None!r})"
        )


def default_config_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    """Resolve the OS-standard per-user private configuration directory."""
    environ = os.environ if env is None else env
    if os.name == "nt":
        appdata = environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata) / CONFIG_DIR_NAME
        return Path.home() / "AppData" / "Roaming" / CONFIG_DIR_NAME

    xdg = environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg) / CONFIG_DIR_NAME
    return Path.home() / ".config" / CONFIG_DIR_NAME


class ConfigStore:
    """Loads and saves non-secret Paymos LibreOffice settings with POSIX 0o600 permissions."""

    def __init__(self, config_dir: Optional[Path] = None) -> None:
        self._config_dir = Path(config_dir) if config_dir is not None else default_config_dir()

    @property
    def config_dir(self) -> Path:
        return self._config_dir

    @property
    def config_path(self) -> Path:
        return self._config_dir / CONFIG_FILE_NAME

    def validate_config(self, config: PaymosExtensionConfig) -> PaymosExtensionConfig:
        """Validate and normalize a PaymosExtensionConfig without performing disk I/O."""
        key_env: Optional[str] = None
        if config.api_key is None or config.api_key == "":
            clean_key = ""
        elif isinstance(config.api_key, str):
            clean_key = config.api_key.strip()
            if clean_key:
                clean_key, key_env = validate_payment_api_key(clean_key)
        else:
            raise PaymosConfigurationError("api_key must be a string or empty.")

        clean_project = validate_project_id(config.project_id)

        if config.base_url is None or (isinstance(config.base_url, str) and not config.base_url.strip()):
            raw_base = PAYMOS_API_BASE_URL
        elif isinstance(config.base_url, str):
            raw_base = config.base_url.strip()
        else:
            raise PaymosConfigurationError("base_url must be a string.")
        clean_base_url = normalize_base_url(
            raw_base,
            allow_loopback_http=(key_env != "live"),
        )

        if config.default_currency is None or (
            isinstance(config.default_currency, str) and not config.default_currency.strip()
        ):
            clean_currency = "USD"
        elif isinstance(config.default_currency, str):
            clean_currency = config.default_currency.strip().upper()
        else:
            raise PaymosConfigurationError("default_currency must be a string.")
        if not is_supported_currency(clean_currency):
            raise PaymosConfigurationError(f"Unsupported default_currency: {clean_currency!r}.")

        if config.default_network is None or (
            isinstance(config.default_network, str) and not config.default_network.strip()
        ):
            clean_network = ""
        elif isinstance(config.default_network, str):
            clean_network = config.default_network.strip().upper()
        else:
            raise PaymosConfigurationError("default_network must be a string.")
        if clean_network and not is_deposit_network(clean_network):
            raise PaymosConfigurationError(f"Unsupported default_network: {clean_network!r}.")

        return PaymosExtensionConfig(
            api_key=clean_key,
            project_id=clean_project,
            base_url=clean_base_url,
            default_currency=clean_currency,
            default_network=clean_network,
        )

    def load(self) -> PaymosExtensionConfig:
        """Load saved non-secret configuration; returns defaults if file does not exist."""
        _reject_if_symlink(self._config_dir, "config directory")
        path = self.config_path
        _reject_if_symlink(path, "config file")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError:
            return PaymosExtensionConfig()
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise PaymosConfigurationError(
                    f"Refusing to load symlinked config file: {path.name}"
                ) from None
            raise PaymosConfigurationError(f"Unable to read Paymos config file: {exc}") from None

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PaymosConfigurationError("Paymos config path must be a regular file.")
            if st.st_size > MAX_CONFIG_FILE_BYTES:
                raise PaymosConfigurationError(
                    f"Paymos config file exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes)."
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1  # ownership transferred to handle
                raw_bytes = handle.read(MAX_CONFIG_FILE_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)

        if len(raw_bytes) > MAX_CONFIG_FILE_BYTES:
            raise PaymosConfigurationError(
                f"Paymos config file exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes)."
            )

        try:
            raw_text = raw_bytes.decode("utf-8", errors="strict")
            data = json.loads(raw_text, parse_constant=reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise PaymosConfigurationError("Saved Paymos configuration file is invalid JSON.") from exc

        if not isinstance(data, dict):
            raise PaymosConfigurationError("Saved Paymos configuration must be a JSON object.")

        raw_key = data.get("api_key", "")
        raw_project = data.get("project_id", "")
        raw_base = data.get("base_url", PAYMOS_API_BASE_URL)
        raw_currency = data.get("default_currency", "USD")
        raw_network = data.get("default_network", "")

        return self.validate_config(
            PaymosExtensionConfig(
                api_key="" if raw_key is None else raw_key,
                project_id="" if raw_project is None else raw_project,
                base_url=PAYMOS_API_BASE_URL if raw_base is None else raw_base,
                default_currency="USD" if raw_currency is None else raw_currency,
                default_network="" if raw_network is None else raw_network,
            )
        )

    def save(
        self,
        config: PaymosExtensionConfig,
        *,
        extra_fields: Optional[Mapping[str, Any]] = None,
    ) -> Path:
        """Atomically persist ONLY non-secret settings to user config file (POSIX 0o600).

        Explicitly rejects symlinks and any attempt to persist ``api_secret``,
        ``webhook_secret``, or Payout ``rk_*`` keys to disk.
        """
        if extra_fields:
            forbidden_present = sorted(
                k for k in extra_fields if str(k).lower() in _FORBIDDEN_PERSISTED_KEYS
            )
            if forbidden_present:
                raise PaymosConfigurationError(
                    f"Refusing to persist secret fields to disk: {', '.join(forbidden_present)}. "
                    "Use SessionSecretStore or PAYMOS_API_SECRET environment variable instead."
                )

        validated = self.validate_config(config)
        persisted = validated.to_persisted_dict()
        # Defensive allowlist filter so secret fields can never enter the JSON payload.
        safe_payload = {k: v for k, v in persisted.items() if k in _PERSISTED_KEYS}
        serialized = json.dumps(safe_payload, indent=2, sort_keys=True) + "\n"

        _reject_if_symlink(self._config_dir, "config directory")
        _reject_if_symlink(self.config_path, "config file")

        self._config_dir.mkdir(parents=True, exist_ok=True)
        dir_st = os.lstat(str(self._config_dir))
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise PaymosConfigurationError("Config directory must be a real directory, not a symlink.")
        if os.name == "posix":
            os.chmod(self._config_dir, stat.S_IRWXU)

        fd, tmp_name = tempfile.mkstemp(
            prefix=".paymos-config-",
            suffix=".tmp",
            dir=str(self._config_dir),
        )
        tmp_path = Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            _reject_if_symlink(self.config_path, "config file")
            # Atomic rename preserves the temp file's 0o600 inode without post-rename chmod TOCTOU.
            os.replace(str(tmp_path), str(self.config_path))
        except Exception:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

        return self.config_path


def resolve_runtime_credentials(
    *,
    config_store: Optional[ConfigStore] = None,
    session_secrets: Optional[SessionSecretStore] = None,
    env: Optional[Mapping[str, str]] = None,
    override_api_key: Optional[str] = None,
    override_api_secret: Optional[str] = None,
) -> tuple[str, str, PaymosExtensionConfig]:
    """Resolve runtime Payment credentials from session memory / env vars + non-secret config.

    Secret precedence (never read from disk or documents):
      1. ``override_api_secret``
      2. ``session_secrets.get_api_secret()``
      3. ``PAYMOS_API_SECRET`` environment variable
    """
    environ = os.environ if env is None else env
    cfg = config_store.load() if config_store is not None else PaymosExtensionConfig()

    api_key = (
        (override_api_key or "").strip()
        or environ.get("PAYMOS_API_KEY", "").strip()
        or cfg.api_key
    )
    clean_key, key_env = validate_payment_api_key(api_key)

    api_secret = (
        (override_api_secret or "").strip()
        or (session_secrets.get_api_secret() if session_secrets is not None else None)
        or environ.get("PAYMOS_API_SECRET", "").strip()
    )
    if not api_secret:
        raise PaymosConfigurationError(
            "Paymos API secret is not set. Provide PAYMOS_API_SECRET in your environment "
            "or enter it for the current LibreOffice session (never saved to disk or documents)."
        )
    clean_secret = validate_payment_api_secret(api_secret, key_env)

    env_base_url = environ.get("PAYMOS_BASE_URL", "").strip()
    env_project_id = environ.get("PAYMOS_PROJECT_ID", "").strip()
    effective_project_id = validate_project_id(env_project_id) if env_project_id else cfg.project_id
    effective_base_url = normalize_base_url(
        env_base_url or cfg.base_url,
        allow_loopback_http=(key_env == "test"),
    )
    effective_cfg = PaymosExtensionConfig(
        api_key=clean_key,
        project_id=effective_project_id,
        base_url=effective_base_url,
        default_currency=cfg.default_currency,
        default_network=cfg.default_network,
    )
    return clean_key, clean_secret, effective_cfg
