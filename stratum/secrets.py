"""Cross-platform zero-dependency secret storage for Stratum.

Resolution order:
  1. Environment variable (`GEMINI_API_KEY`)
  2. Native OS secret store:
     - macOS: Keychain (`security` CLI; writes via stdin pipe to avoid argv exposure)
     - Linux: Secret Service (`secret-tool` CLI; writes via stdin pipe)
     - Windows: DPAPI (`CryptProtectData` / `CryptUnprotectData` via stdlib `ctypes`)
  3. Protected out-of-workspace local config file (`<config_dir>/secrets.json`, atomic `0o600`)

Security invariants:
  - Secret values are NEVER printed, logged, or embedded in exception messages.
  - Fallback config files live strictly under `<config_dir>` (respecting
    `STRATUM_CONFIG_DIR`), never inside a project workspace.
  - Symlinks pointing outside `<config_dir>` are always rejected.
"""
from __future__ import annotations

import base64
import ctypes
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

from stratum.security import is_within as _is_within

logger = logging.getLogger(__name__)
_SECRETS_FILE_LOCK = threading.RLock()

DEFAULT_SERVICE_NAME = "GEMINI_API_KEY"
DEFAULT_ACCOUNT_NAME = "stratum"
LEGACY_ACCOUNT_NAME = "stack-harness"
DEFAULT_USER_CONFIG_DIR = Path.home() / ".config" / "stratum"
LEGACY_USER_CONFIG_DIR = Path.home() / ".config" / "stack-harness"
SECRETS_FILENAME = "secrets.json"
DPAPI_FILENAME = "secrets.dpapi.json"
MAX_API_KEY_LENGTH = 512

STORAGE_LABELS: dict[str, str] = {
    "env": "environment variable",
    "keychain": "macOS Keychain",
    "secret_service": "Linux Secret Service",
    "dpapi": "Windows DPAPI (encrypted local store)",
    "file": "protected local config (0600)",
    "custom": "custom backend",
    "missing": "not configured",
}


def resolve_config_dir(config_dir: Path | str | None = None) -> Path:
    """Resolve out-of-workspace user config directory."""
    if config_dir is not None:
        return Path(config_dir).expanduser().resolve()
    env_raw = (os.environ.get("STRATUM_CONFIG_DIR") or "").strip()
    if env_raw:
        return Path(env_raw).expanduser().resolve()
    return DEFAULT_USER_CONFIG_DIR.resolve()


def detect_storage_backend() -> tuple[str, str]:
    """Return `(backend_id, plain_english_label)` for the preferred secret writer on this OS."""
    if sys.platform == "darwin" and shutil.which("security"):
        return "keychain", STORAGE_LABELS["keychain"]
    if sys.platform.startswith("linux") and shutil.which("secret-tool"):
        return "secret_service", STORAGE_LABELS["secret_service"]
    if sys.platform == "win32":
        return "dpapi", STORAGE_LABELS["dpapi"]
    return "file", STORAGE_LABELS["file"]


def _validate_identifier(value: str, field_name: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned or len(cleaned) > 128:
        raise ValueError(f"Invalid {field_name}.")
    if any(ord(ch) < 33 or ord(ch) > 126 or ch in ('"', "'", "\\") for ch in cleaned):
        raise ValueError(f"Invalid characters in {field_name}.")
    return cleaned


def _validate_api_key(raw_key: str) -> str:
    cleaned = (raw_key or "").strip()
    if not cleaned:
        raise ValueError("API key cannot be empty.")
    if len(cleaned) > MAX_API_KEY_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if any(ord(ch) < 33 or ord(ch) > 126 or ch in ('"', "'", "\\") for ch in cleaned):
        raise ValueError("API key contains unsupported whitespace, control, or quote characters.")
    return cleaned


def _safe_config_file(cfg_dir: Path, filename: str, *, create_dir: bool = False) -> Path | None:
    if create_dir:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(cfg_dir, 0o700)
            except OSError as exc:
                logger.warning("Failed enforcing 0700 on config dir %s: %s", cfg_dir.name, exc)
                return None
    try:
        if not cfg_dir.is_dir():
            return None
        target = cfg_dir / filename
        if target.is_symlink():
            return None
        cfg_real = Path(os.path.realpath(cfg_dir))
        target_real = Path(os.path.realpath(target))
    except OSError as exc:
        logger.debug("Unable to resolve config file path %s: %s", filename, exc)
        return None
    if not _is_within(target_real, cfg_real):
        return None
    return target


def _atomic_write_json_0600(target: Path, payload: dict[str, Any]) -> None:
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as unlink_exc:
                logger.debug("Failed removing temp secret file %s: %s", tmp.name, unlink_exc)
        raise


def _read_json_map(target: Path | None) -> dict[str, str]:
    if target is None or not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.debug("Skipping unreadable secret store file %s: %s", target.name, exc)
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def _run_secret_cmd(argv: list[str], *, stdin_text: str | None = None, label: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("%s unavailable or timed out: %s", label, exc)
        return None


def _read_macos_keychain(service: str, account: str = DEFAULT_ACCOUNT_NAME) -> str | None:
    # Prefer Stratum account first, with read-only fallback to legacy stack-harness and service-only items.
    cmds: list[list[str]] = [["security", "find-generic-password", "-a", account, "-s", service, "-w"]]
    if account == DEFAULT_ACCOUNT_NAME:
        cmds.append(["security", "find-generic-password", "-a", LEGACY_ACCOUNT_NAME, "-s", service, "-w"])
    cmds.append(["security", "find-generic-password", "-s", service, "-w"])
    for cmd in cmds:
        proc = _run_secret_cmd(cmd, label="macOS Keychain lookup")
        if proc is not None and proc.returncode == 0:
            val = (proc.stdout or "").strip()
            if val:
                return val
    return None


def _write_macos_keychain(service: str, account: str, secret: str) -> bool:
    if not shutil.which("security"):
        return False
    # Pass command over stdin to `security -i` so the secret never appears in process argv.
    cmd_line = f'add-generic-password -U -a "{account}" -s "{service}" -w "{secret}"\n'
    proc = _run_secret_cmd(["security", "-i"], stdin_text=cmd_line, label="macOS Keychain write")
    return proc is not None and proc.returncode == 0


def _delete_macos_keychain(service: str, account: str = DEFAULT_ACCOUNT_NAME) -> bool:
    if not shutil.which("security"):
        return False
    deleted = False
    cmds: list[list[str]] = [["security", "delete-generic-password", "-a", account, "-s", service]]
    if account == DEFAULT_ACCOUNT_NAME:
        cmds.append(["security", "delete-generic-password", "-a", LEGACY_ACCOUNT_NAME, "-s", service])
    cmds.append(["security", "delete-generic-password", "-s", service])
    for cmd in cmds:
        proc = _run_secret_cmd(cmd, label="macOS Keychain delete")
        if proc is not None and proc.returncode == 0:
            deleted = True
    return deleted


def _read_linux_secret_service(service: str, account: str) -> str | None:
    if not shutil.which("secret-tool"):
        return None
    accounts = [account, LEGACY_ACCOUNT_NAME] if account == DEFAULT_ACCOUNT_NAME else [account]
    for acct in accounts:
        proc = _run_secret_cmd(
            ["secret-tool", "lookup", "service", service, "account", acct],
            label="Linux secret-tool lookup",
        )
        if proc is not None and proc.returncode == 0:
            val = (proc.stdout or "").strip()
            if val:
                return val
    return None


def _write_linux_secret_service(service: str, account: str, secret: str) -> bool:
    if not shutil.which("secret-tool"):
        return False
    proc = _run_secret_cmd(
        [
            "secret-tool",
            "store",
            "--label=Stratum API Key",
            "service",
            service,
            "account",
            account,
        ],
        stdin_text=secret,
        label="Linux secret-tool store",
    )
    return proc is not None and proc.returncode == 0


def _delete_linux_secret_service(service: str, account: str) -> bool:
    if not shutil.which("secret-tool"):
        return False
    accounts = [account, LEGACY_ACCOUNT_NAME] if account == DEFAULT_ACCOUNT_NAME else [account]
    deleted = False
    for acct in accounts:
        proc = _run_secret_cmd(
            ["secret-tool", "clear", "service", service, "account", acct],
            label="Linux secret-tool clear",
        )
        if proc is not None and proc.returncode == 0:
            deleted = True
    return deleted


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]


def _configure_dpapi_prototypes(windll: Any) -> tuple[Any, Any, Any]:
    blob_ptr = ctypes.POINTER(_DataBlob)
    protect = windll.crypt32.CryptProtectData
    protect.argtypes = [
        blob_ptr, ctypes.c_wchar_p, blob_ptr, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_uint32, blob_ptr,
    ]
    protect.restype = ctypes.c_int

    unprotect = windll.crypt32.CryptUnprotectData
    unprotect.argtypes = [
        blob_ptr, ctypes.c_void_p, blob_ptr, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_uint32, blob_ptr,
    ]
    unprotect.restype = ctypes.c_int

    local_free = windll.kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    return protect, unprotect, local_free


def _dpapi_protect(plaintext: bytes) -> bytes | None:
    if sys.platform != "win32":
        return None
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    protect, _unprotect, local_free = _configure_dpapi_prototypes(windll)
    buf = ctypes.create_string_buffer(plaintext)
    blob_in = _DataBlob(len(plaintext), ctypes.cast(buf, ctypes.c_void_p).value)
    blob_out = _DataBlob()
    if not protect(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            local_free(blob_out.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes | None:
    if sys.platform != "win32":
        return None
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    _protect, unprotect, local_free = _configure_dpapi_prototypes(windll)
    buf = ctypes.create_string_buffer(ciphertext)
    blob_in = _DataBlob(len(ciphertext), ctypes.cast(buf, ctypes.c_void_p).value)
    blob_out = _DataBlob()
    if not unprotect(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            local_free(blob_out.pbData)


def _read_windows_dpapi(service: str, cfg_dir: Path) -> str | None:
    entries = _read_json_map(_safe_config_file(cfg_dir, DPAPI_FILENAME, create_dir=False))
    encoded = entries.get(service)
    if not encoded:
        return None
    try:
        decrypted = _dpapi_unprotect(base64.b64decode(encoded.encode("ascii")))
    except (ValueError, UnicodeError) as exc:
        logger.debug("Invalid DPAPI blob encoding for %s: %s", service, exc)
        return None
    if not decrypted:
        return None
    val = decrypted.decode("utf-8", errors="ignore").strip()
    return val or None


def _write_windows_dpapi(service: str, secret: str, cfg_dir: Path) -> bool:
    encrypted = _dpapi_protect(secret.encode("utf-8"))
    if not encrypted:
        return False
    with _SECRETS_FILE_LOCK:
        target = _safe_config_file(cfg_dir, DPAPI_FILENAME, create_dir=True)
        if target is None:
            return False
        entries = _read_json_map(target)
        entries[service] = base64.b64encode(encrypted).decode("ascii")
        _atomic_write_json_0600(target, entries)
    return True


def _read_file_fallback(service: str, cfg_dir: Path) -> str | None:
    entries = _read_json_map(_safe_config_file(cfg_dir, SECRETS_FILENAME, create_dir=False))
    val = (entries.get(service) or "").strip()
    return val or None


def _write_file_fallback(service: str, secret: str, cfg_dir: Path) -> None:
    with _SECRETS_FILE_LOCK:
        target = _safe_config_file(cfg_dir, SECRETS_FILENAME, create_dir=True)
        if target is None:
            raise RuntimeError("Refusing to write secret to unsafe config path.")
        entries = _read_json_map(target)
        entries[service] = secret
        _atomic_write_json_0600(target, entries)


def _remove_file_entry(service: str, cfg_dir: Path, filename: str) -> bool:
    with _SECRETS_FILE_LOCK:
        target = _safe_config_file(cfg_dir, filename, create_dir=False)
        if target is None or not target.is_file():
            return False
        entries = _read_json_map(target)
        if service not in entries:
            return False
        del entries[service]
        if entries:
            _atomic_write_json_0600(target, entries)
        else:
            try:
                target.unlink()
            except OSError as exc:
                logger.debug("Failed removing empty secret file %s: %s", target.name, exc)
                return False
        return True


def load_api_key_with_source(
    *,
    keychain_service: str = DEFAULT_SERVICE_NAME,
    account: str = DEFAULT_ACCOUNT_NAME,
    config_dir: Path | str | None = None,
) -> tuple[str, str]:
    """Load API key and return `(secret, source)` where source is env/keychain/secret_service/dpapi/file."""
    service = _validate_identifier(keychain_service, "keychain_service")
    acct = _validate_identifier(account, "account")

    env_key = (os.environ.get(service) or "").strip()
    if env_key:
        return env_key, "env"

    cfg_dir = resolve_config_dir(config_dir)
    allow_legacy_dir = (config_dir is None) and not (os.environ.get("STRATUM_CONFIG_DIR") or "").strip()
    legacy_dir = LEGACY_USER_CONFIG_DIR.resolve() if allow_legacy_dir else None
    if sys.platform == "darwin":
        kc_val = _read_macos_keychain(service, acct)
        if kc_val:
            return kc_val, "keychain"
    elif sys.platform.startswith("linux"):
        ss_val = _read_linux_secret_service(service, acct)
        if ss_val:
            return ss_val, "secret_service"
    elif sys.platform == "win32":
        dp_val = _read_windows_dpapi(service, cfg_dir)
        if dp_val:
            return dp_val, "dpapi"
        if legacy_dir is not None and legacy_dir != cfg_dir:
            leg_dp = _read_windows_dpapi(service, legacy_dir)
            if leg_dp:
                return leg_dp, "dpapi"

    file_val = _read_file_fallback(service, cfg_dir)
    if file_val:
        return file_val, "file"
    if legacy_dir is not None and legacy_dir != cfg_dir:
        leg_file = _read_file_fallback(service, legacy_dir)
        if leg_file:
            return leg_file, "file"

    raise RuntimeError(
        f"{service} not found in environment, OS secret store, or local config "
        f"(service={service!r})."
    )


def load_api_key(
    *,
    keychain_service: str = DEFAULT_SERVICE_NAME,
    config_dir: Path | str | None = None,
) -> str:
    """Load API key from env, OS secret store, or protected local config (never prints secret)."""
    secret, _src = load_api_key_with_source(
        keychain_service=keychain_service,
        config_dir=config_dir,
    )
    return secret


def store_api_key(
    api_key: str,
    *,
    keychain_service: str = DEFAULT_SERVICE_NAME,
    account: str = DEFAULT_ACCOUNT_NAME,
    config_dir: Path | str | None = None,
) -> str:
    """Store API key in OS native secret store (or atomic 0600 fallback file). Returns backend source."""
    service = _validate_identifier(keychain_service, "keychain_service")
    acct = _validate_identifier(account, "account")
    secret = _validate_api_key(api_key)
    cfg_dir = resolve_config_dir(config_dir)

    if sys.platform == "darwin" and _write_macos_keychain(service, acct, secret):
        _remove_file_entry(service, cfg_dir, SECRETS_FILENAME)
        return "keychain"
    if sys.platform.startswith("linux") and _write_linux_secret_service(service, acct, secret):
        _remove_file_entry(service, cfg_dir, SECRETS_FILENAME)
        return "secret_service"
    if sys.platform == "win32" and _write_windows_dpapi(service, secret, cfg_dir):
        _remove_file_entry(service, cfg_dir, SECRETS_FILENAME)
        return "dpapi"

    _write_file_fallback(service, secret, cfg_dir)
    return "file"


def delete_api_key(
    *,
    keychain_service: str = DEFAULT_SERVICE_NAME,
    account: str = DEFAULT_ACCOUNT_NAME,
    config_dir: Path | str | None = None,
) -> bool:
    """Remove stored API key from OS secret store and fallback config files."""
    service = _validate_identifier(keychain_service, "keychain_service")
    acct = _validate_identifier(account, "account")
    cfg_dir = resolve_config_dir(config_dir)
    removed = False
    if sys.platform == "darwin":
        removed = _delete_macos_keychain(service, acct) or removed
    elif sys.platform.startswith("linux"):
        removed = _delete_linux_secret_service(service, acct) or removed
    removed = _remove_file_entry(service, cfg_dir, DPAPI_FILENAME) or removed
    removed = _remove_file_entry(service, cfg_dir, SECRETS_FILENAME) or removed
    return removed


__all__ = [
    "DEFAULT_ACCOUNT_NAME",
    "DEFAULT_SERVICE_NAME",
    "DEFAULT_USER_CONFIG_DIR",
    "DPAPI_FILENAME",
    "LEGACY_ACCOUNT_NAME",
    "LEGACY_USER_CONFIG_DIR",
    "SECRETS_FILENAME",
    "STORAGE_LABELS",
    "delete_api_key",
    "detect_storage_backend",
    "load_api_key",
    "load_api_key_with_source",
    "resolve_config_dir",
    "store_api_key",
]
