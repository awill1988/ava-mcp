"""Unified AWS Verified Access (AVA) OAuth cookie manager and MCP launcher.

Manages browser-captured AWS Verified Access session cookies (IDCSessionToken)
and injects them into any HTTP MCP server (via `headers` as a Claude Code
`headersHelper`) or stdio MCP server (via `exec` with env injection).

Python 3.9+ standard library only (macOS and Linux).
"""

from __future__ import annotations

import argparse
import base64
import configparser
import fcntl
import getpass
import json
import os
import plistlib
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

DEFAULT_PROBE_PATH = "/"

FIREFOX, CHROMIUM = "firefox", "chromium"
OFFICIAL_MAC_FIREFOX = "org.mozilla.firefox"
KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

MAC_BUNDLES = {
    "org.mozilla.firefox": FIREFOX,
    "org.mozilla.firefoxdeveloperedition": FIREFOX,
    "org.mozilla.nightly": FIREFOX,
    "com.google.chrome": CHROMIUM,
    "com.google.chrome.beta": CHROMIUM,
    "org.chromium.chromium": CHROMIUM,
    "com.microsoft.edgemac": CHROMIUM,
    "com.brave.browser": CHROMIUM,
    "company.thebrowser.browser": CHROMIUM,
    "com.vivaldi.vivaldi": CHROMIUM,
    "com.operasoftware.opera": CHROMIUM,
}
LINUX_DESKTOPS = (
    ("firefox", FIREFOX, ("firefox",)),
    ("google-chrome", CHROMIUM, ("google-chrome", "google-chrome-stable")),
    ("chromium", CHROMIUM, ("chromium", "chromium-browser")),
    ("microsoft-edge", CHROMIUM, ("microsoft-edge", "microsoft-edge-stable")),
    ("brave-browser", CHROMIUM, ("brave-browser",)),
    ("vivaldi", CHROMIUM, ("vivaldi", "vivaldi-stable")),
)
FALLBACK_MAC_BUNDLES = (
    "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition",
    "org.mozilla.nightly",
    "com.google.chrome",
    "com.microsoft.edgemac",
    "com.brave.browser",
    "org.chromium.chromium",
)

Browser = Tuple[str, str, str]


@dataclass(frozen=True)
class FirefoxProfile:
    path: Path
    display_name: str
    ini_name: str = ""
    fxa_email: str = ""
    running: bool = False

    def label(self) -> str:
        name = self.display_name or self.ini_name or self.path.name
        if self.fxa_email:
            return f"{name} ({self.fxa_email})"
        return name


def state_dir(override: Optional[str] = None) -> Path:
    if override:
        return Path(os.path.expanduser(override))
    env_dir = os.environ.get("AVA_MCP_STATE_DIR") or os.environ.get("AVA_SESSION_DIR")
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(xdg) / "ava-mcp"


def resolve_perimeter(value: Optional[str]) -> str:
    perimeter = (value if value is not None else os.environ.get("AVA_MCP_PERIMETER") or "").strip()
    if not perimeter:
        raise ValueError("missing --perimeter (or set AVA_MCP_PERIMETER)")
    normalize_perimeter(perimeter)
    return perimeter


def resolve_probe_path(value: Optional[str]) -> str:
    probe = (value if value is not None else os.environ.get("AVA_MCP_PROBE_PATH") or DEFAULT_PROBE_PATH).strip()
    return probe or DEFAULT_PROBE_PATH


def normalize_perimeter(perimeter: str) -> Tuple[str, str]:
    base = perimeter.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError(f"invalid perimeter URL: {perimeter}")
    return base, parsed.hostname


def probe_url(perimeter: str, probe_path: str) -> str:
    base, _ = normalize_perimeter(perimeter)
    path = probe_path if probe_path.startswith("/") else f"/{probe_path}"
    return f"{base}{path}"


def say(key: str, status: str, detail: str = "") -> None:
    print(f"{key}: {status}{' ' + detail if detail else ''}", flush=True)


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_first_line(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").splitlines()[0].strip()
    except (OSError, IndexError):
        return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_status(url: str, headers: dict, timeout: float = 5.0) -> Tuple[int, bytes]:
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "ava-mcp/1", **headers})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536)
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except Exception:
        return 0, b""


def refused(code: int) -> bool:
    return 300 <= code < 400 or code == 401


def accepted(code: int) -> bool:
    return code != 0 and not refused(code)


def session_status(cookie: str, url: str, timeout: float = 5.0) -> int:
    if not cookie:
        return 0
    return http_status(url, {"Cookie": cookie}, timeout=timeout)[0]


def engine_for_binary(binary: str) -> str:
    return FIREFOX if "firefox" in os.path.basename(binary).lower() else CHROMIUM


def mac_app_binary(bundle_id: str) -> Optional[str]:
    try:
        found = subprocess.run(
            ["mdfind", f'kMDItemCFBundleIdentifier == "{bundle_id}"c'],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.split("\n")
    except (OSError, subprocess.SubprocessError):
        return None
    for app in (p for p in found if p.endswith(".app")):
        try:
            with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
                exe = plistlib.load(f).get("CFBundleExecutable")
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        binary = os.path.join(app, "Contents", "MacOS", exe or "")
        if exe and os.access(binary, os.X_OK):
            return binary
    return None


def mac_default_bundle() -> str:
    prefs = Path.home() / "Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist"
    try:
        with open(prefs, "rb") as f:
            handlers = plistlib.load(f).get("LSHandlers", [])
    except (OSError, plistlib.InvalidFileException, ValueError):
        return ""
    for h in handlers:
        if h.get("LSHandlerURLScheme") == "https":
            return str(h.get("LSHandlerRoleAll", "")).lower()
    return ""


def linux_default_desktop() -> str:
    try:
        return (
            subprocess.run(
                ["xdg-settings", "get", "default-web-browser"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            .stdout.strip()
            .lower()
        )
    except (OSError, subprocess.SubprocessError):
        return ""


def find_browser() -> Tuple[Optional[Browser], str]:
    override = os.environ.get("AVA_MCP_BROWSER")
    if override:
        binary = override if os.path.isabs(override) else (shutil.which(override) or "")
        if binary and os.access(binary, os.X_OK):
            return (engine_for_binary(binary), binary, os.path.basename(binary)), "from browser override"
        return None, f"browser override {override} is not an executable browser"

    if sys.platform == "darwin":
        default = mac_default_bundle()
        official_ff = mac_app_binary(OFFICIAL_MAC_FIREFOX)
        if official_ff:
            note = (
                "official Firefox (your default browser)"
                if default == OFFICIAL_MAC_FIREFOX
                else "official Firefox"
            )
            return (FIREFOX, official_ff, Path(official_ff).parents[2].stem), note
        if default in MAC_BUNDLES:
            binary = mac_app_binary(default)
            if binary:
                return (MAC_BUNDLES[default], binary, Path(binary).parents[2].stem), "your default browser"
        why = "Safari can't be automated" if default == "com.apple.safari" else "your default browser can't be automated"
        for bundle in FALLBACK_MAC_BUNDLES:
            binary = mac_app_binary(bundle)
            if binary:
                return (MAC_BUNDLES[bundle], binary, Path(binary).parents[2].stem), f"{why}; using it instead"
        return None, f"{why}, and no Firefox, Chrome, Edge, Brave or Chromium is installed"

    default = linux_default_desktop()
    official_ff = shutil.which("firefox")
    if official_ff:
        note = "official Firefox (your default browser)" if default.startswith("firefox") else "official Firefox"
        return (FIREFOX, official_ff, "firefox"), note
    ordered = sorted(LINUX_DESKTOPS, key=lambda d: not default.startswith(d[0]))
    for prefix, engine, names in ordered:
        for name in names:
            binary = shutil.which(name)
            if binary:
                note = (
                    "your default browser"
                    if default.startswith(prefix)
                    else "your default browser can't be automated; using it instead"
                )
                return (engine, binary, name), note
    return None, "no Firefox, Chrome, Edge, Brave, Chromium or Vivaldi on PATH"


def _slug(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def firefox_roots() -> List[Path]:
    override = os.environ.get("AVA_MCP_FIREFOX_ROOT")
    if override:
        p = Path(os.path.expanduser(override))
        return [p] if p.is_dir() else []
    if sys.platform == "darwin":
        candidates = [Path.home() / "Library/Application Support/Firefox"]
    else:
        candidates = [
            Path.home() / ".mozilla/firefox",
            Path.home() / "snap/firefox/common/.mozilla/firefox",
            Path.home() / ".var/app/org.mozilla.firefox/.mozilla/firefox",
        ]
    return [p for p in candidates if p.is_dir()]


def _copy_sqlite_snapshot(src_db: Path, dest_dir: Path) -> Path:
    dest_db = dest_dir / src_db.name
    shutil.copy2(src_db, dest_db)
    for suffix in ("-wal", "-shm"):
        companion = Path(f"{src_db}{suffix}")
        if companion.exists():
            try:
                shutil.copy2(companion, Path(f"{dest_db}{suffix}"))
            except OSError:
                pass
    return dest_db


def read_mozlz4(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) < 12 or raw[:8] != b"mozLz40\x00":
        raise ValueError(f"not a mozLz4 file: {path}")
    (out_len,) = struct.unpack("<I", raw[8:12])
    if out_len == 0:
        return b""
    src = raw[12:]
    out = bytearray()
    i, n = 0, len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                if i >= n:
                    raise ValueError("truncated mozLz4 literal length")
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        if i + lit_len > n:
            raise ValueError("truncated mozLz4 literal payload")
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        if i + 2 > n:
            raise ValueError("truncated mozLz4 match offset")
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise ValueError("invalid mozLz4 match offset")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                if i >= n:
                    raise ValueError("truncated mozLz4 match length")
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        for j in range(match_len):
            out.append(out[start + j])
    if len(out) != out_len:
        raise ValueError(f"mozLz4 size mismatch: expected {out_len}, got {len(out)}")
    return bytes(out)


def cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    req = request_path.split("?", 1)[0] or "/"
    if not req.startswith("/"):
        req = f"/{req}"
    cp = cookie_path or "/"
    if req == cp:
        return True
    if req.startswith(cp) and (cp.endswith("/") or req[len(cp)] == "/"):
        return True
    return False


def _normalize_cookie_expiry(expiry: object) -> Optional[float]:
    if expiry is None or isinstance(expiry, bool):
        return None
    try:
        val = float(expiry)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    return val / 1000.0 if val > 10_000_000_000 else val


def _sessionstore_cookies(profile_dir: Path) -> List[dict]:
    candidates = [
        profile_dir / "sessionstore-backups/recovery.jsonlz4",
        profile_dir / "sessionstore-backups/recovery.baklz4",
        profile_dir / "sessionstore.jsonlz4",
    ]
    for candidate in candidates:
        if not candidate.exists():
            continue
        try:
            payload = json.loads(read_mozlz4(candidate).decode("utf-8"))
            cookies = payload.get("cookies")
            if isinstance(cookies, list):
                return cookies
        except (OSError, ValueError, UnicodeDecodeError):
            continue
    return []


def _sqlite_cookies(profile_dir: Path) -> List[Tuple[str, str, str, str, Optional[float]]]:
    db_path = profile_dir / "cookies.sqlite"
    if not db_path.exists():
        return []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            snap = _copy_sqlite_snapshot(db_path, Path(tmp))
            conn = sqlite3.connect(str(snap))
            try:
                rows = conn.execute("SELECT name, value, host, path, expiry FROM moz_cookies").fetchall()
            finally:
                conn.close()
    except (OSError, sqlite3.Error):
        return []
    out: List[Tuple[str, str, str, str, Optional[float]]] = []
    for name, value, host, path, expiry in rows:
        if name and host:
            out.append((str(name), str(value or ""), str(host), str(path or "/"), _normalize_cookie_expiry(expiry)))
    return out


def read_firefox_profile_cookies(profile_dir: Path, host: str, probe_path: str = "/") -> str:
    target = host.lstrip(".").lower()
    now = time.time()
    by_name: Dict[str, str] = {}

    for name, value, c_host, c_path, exp in _sqlite_cookies(profile_dir):
        if c_host.lstrip(".").lower() != target:
            continue
        if exp is not None and exp <= now:
            continue
        if not cookie_path_matches(probe_path, c_path):
            continue
        by_name[name] = value

    for c in _sessionstore_cookies(profile_dir):
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "")
        c_host = str(c.get("host") or c.get("domain") or "")
        c_path = str(c.get("path") or "/")
        if not name or c_host.lstrip(".").lower() != target:
            continue
        exp = _normalize_cookie_expiry(c.get("expiry"))
        if exp is not None and exp <= now:
            continue
        if not cookie_path_matches(probe_path, c_path):
            continue
        by_name[name] = str(c.get("value") or "")

    return "; ".join(f"{k}={v}" for k, v in by_name.items())


def _profile_cookie_hosts(profile_dir: Path) -> Set[str]:
    hosts: Set[str] = set()
    db_path = profile_dir / "cookies.sqlite"
    if db_path.exists():
        try:
            with tempfile.TemporaryDirectory() as tmp:
                snap = _copy_sqlite_snapshot(db_path, Path(tmp))
                conn = sqlite3.connect(str(snap))
                try:
                    for (h,) in conn.execute("SELECT DISTINCT host FROM moz_cookies WHERE host IS NOT NULL"):
                        hosts.add(str(h).lstrip(".").lower())
                finally:
                    conn.close()
        except (OSError, sqlite3.Error):
            pass
    for c in _sessionstore_cookies(profile_dir):
        if isinstance(c, dict):
            h = str(c.get("host") or c.get("domain") or "").lstrip(".").lower()
            if h:
                hosts.add(h)
    return hosts


def _profile_is_running(profile_dir: Path) -> bool:
    if (profile_dir / "lock").is_symlink():
        return True
    parentlock = profile_dir / ".parentlock"
    if not parentlock.exists():
        return False
    try:
        fd = os.open(str(parentlock), os.O_RDWR)
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def sessionstore_allows_cookies(profile_dir: Path, scheme: str = "https") -> bool:
    level = 0
    pattern = re.compile(r'user_pref\(\s*"browser\.sessionstore\.privacy_level"\s*,\s*(\d+)\s*\)')
    for fname in ("prefs.js", "user.js"):
        fpath = profile_dir / fname
        if not fpath.exists():
            continue
        try:
            for m in pattern.finditer(fpath.read_text(encoding="utf-8", errors="replace")):
                level = int(m.group(1))
        except (OSError, ValueError):
            continue
    return level == 0 if scheme.lower() == "https" else level < 2


def list_firefox_profiles(roots: Optional[List[Path]] = None) -> List[FirefoxProfile]:
    search_roots = roots if roots is not None else firefox_roots()
    profiles: List[FirefoxProfile] = []
    seen: Set[Path] = set()

    for root in search_roots:
        ini_names: Dict[Path, str] = {}
        group_names: Dict[Path, str] = {}
        candidate_dirs: List[Path] = []
        store_dbs: Set[Path] = set()

        ini_path = root / "profiles.ini"
        if ini_path.exists():
            cp = configparser.RawConfigParser()
            try:
                cp.read(str(ini_path), encoding="utf-8")
            except (OSError, configparser.Error):
                cp = configparser.RawConfigParser()
            for section in cp.sections():
                store_id = cp.get(section, "StoreID", fallback="").strip()
                if store_id:
                    db_candidate = root / "Profile Groups" / f"{store_id}.sqlite"
                    if db_candidate.exists():
                        store_dbs.add(db_candidate)
                if not section.lower().startswith("profile"):
                    continue
                raw_path = cp.get(section, "Path", fallback="").strip()
                if not raw_path:
                    continue
                is_rel = cp.get(section, "IsRelative", fallback="1").strip() == "1"
                resolved = (root / raw_path if is_rel else Path(raw_path)).resolve()
                ini_names[resolved] = cp.get(section, "Name", fallback="").strip()
                candidate_dirs.append(resolved)

        pg_dir = root / "Profile Groups"
        if pg_dir.is_dir():
            for db_file in pg_dir.glob("*.sqlite"):
                store_dbs.add(db_file)

        for db_file in sorted(store_dbs):
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    snap = _copy_sqlite_snapshot(db_file, Path(tmp))
                    conn = sqlite3.connect(str(snap))
                    try:
                        rows = conn.execute("SELECT path, name FROM Profiles").fetchall()
                    finally:
                        conn.close()
                for rel_path, disp_name in rows:
                    if not rel_path:
                        continue
                    p_str = str(rel_path)
                    resolved = (Path(p_str) if os.path.isabs(p_str) else (root / p_str)).resolve()
                    if disp_name:
                        group_names[resolved] = str(disp_name).strip()
                    candidate_dirs.append(resolved)
            except (OSError, sqlite3.Error):
                continue

        profiles_subdir = root / "Profiles"
        if profiles_subdir.is_dir():
            for sub in sorted(profiles_subdir.iterdir()):
                if sub.is_dir():
                    candidate_dirs.append(sub.resolve())
        else:
            for sub in sorted(root.iterdir()):
                if sub.is_dir() and (sub / "prefs.js").exists():
                    candidate_dirs.append(sub.resolve())

        for pdir in candidate_dirs:
            if pdir in seen or not pdir.is_dir():
                continue
            seen.add(pdir)
            fxa_email = ""
            si_path = pdir / "signedInUser.json"
            if si_path.exists():
                try:
                    si_data = json.loads(si_path.read_text(encoding="utf-8"))
                    fxa_email = str(((si_data.get("accountData") or {}).get("email")) or "").strip().lower()
                except (OSError, ValueError, AttributeError):
                    fxa_email = ""
            ini_name = ini_names.get(pdir, "")
            disp_name = group_names.get(pdir, "") or ini_name or pdir.name
            profiles.append(
                FirefoxProfile(
                    path=pdir,
                    display_name=disp_name,
                    ini_name=ini_name,
                    fxa_email=fxa_email,
                    running=_profile_is_running(pdir),
                )
            )

    return profiles


def find_firefox_profile(
    perimeter_host: str,
    hint: Optional[str] = None,
    roots: Optional[List[Path]] = None,
) -> Optional[FirefoxProfile]:
    effective_hint = (hint if hint is not None else os.environ.get("AVA_MCP_FIREFOX_PROFILE") or "").strip()
    if effective_hint:
        expanded = Path(os.path.expanduser(effective_hint))
        if expanded.is_dir():
            resolved = expanded.resolve()
            for prof in list_firefox_profiles(roots=roots):
                if prof.path == resolved:
                    return prof
            return FirefoxProfile(
                path=resolved,
                display_name=resolved.name,
                running=_profile_is_running(resolved),
            )

    candidates = list_firefox_profiles(roots=roots)
    if not candidates:
        return None

    perim_host = perimeter_host.lstrip(".").lower()
    perim_parts = [p for p in perim_host.split(".") if p]
    perim_domain = ".".join(perim_parts[-2:]) if len(perim_parts) >= 2 else perim_host
    perim_brand = perim_parts[-2] if len(perim_parts) >= 2 and len(perim_parts[-2]) >= 3 else ""

    hint_low = effective_hint.lower().lstrip("@")
    hint_slug = _slug(hint_low)
    hint_brand = ""
    if hint_low and "@" not in hint_low:
        h_parts = [p for p in hint_low.split(".") if p]
        if len(h_parts) >= 2 and len(h_parts[-2]) >= 3:
            hint_brand = _slug(h_parts[-2])
        elif len(hint_slug) >= 3:
            hint_brand = hint_slug

    best: Optional[FirefoxProfile] = None
    best_score = 0

    for prof in candidates:
        score = 0
        disp_low = prof.display_name.lower()
        ini_low = prof.ini_name.lower()
        dir_low = prof.path.name.lower()
        disp_slug = _slug(prof.display_name)
        ini_slug = _slug(prof.ini_name)
        email = prof.fxa_email.lower()
        email_domain = email.split("@", 1)[1] if "@" in email else ""
        cookie_hosts = _profile_cookie_hosts(prof.path)

        if hint_low:
            if hint_low in (disp_low, ini_low, dir_low) or (email and email == hint_low):
                score += 200
            if email_domain and (email_domain == hint_low or email_domain.endswith(f".{hint_low}")):
                score += 150
            elif email and hint_low in email:
                score += 120
            if hint_slug and (hint_slug in disp_slug or hint_slug in ini_slug):
                score += 100
            if hint_brand and (
                hint_brand in disp_slug
                or hint_brand in ini_slug
                or (email_domain and hint_brand in _slug(email_domain))
            ):
                score += 80
        else:
            if email_domain and (
                email_domain == perim_domain
                or email_domain == perim_host
                or (perim_brand and perim_brand in _slug(email_domain))
            ):
                score += 100
            if perim_brand and (perim_brand in disp_slug or perim_brand in ini_slug):
                score += 80

        if perim_host in cookie_hosts:
            score += 50

        if score > 0:
            if hint_low and any(h == hint_low or h.endswith(f".{hint_low}") for h in cookie_hosts):
                score += 15
            if perim_domain in cookie_hosts:
                score += 15
            if prof.running:
                score += 10

        if score > best_score:
            best_score = score
            best = prof

    return best


class WebSocket:
    """Minimal RFC 6455 client for loopback browser remote-protocol endpoints."""

    def __init__(self, url: str, timeout: float = 10.0):
        parsed = urllib.parse.urlparse(url)
        host, port = parsed.hostname or "127.0.0.1", parsed.port or 80
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self.sock.sendall(
            (
                f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("remote-protocol websocket closed during handshake")
            buf += chunk
        head, self.rest = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.splitlines()[0]:
            raise RuntimeError("remote-protocol websocket upgrade refused")
        self.next_id = 0

    def _read(self, count: int) -> bytes:
        while len(self.rest) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("remote-protocol websocket closed")
            self.rest += chunk
        out, self.rest = self.rest[:count], self.rest[count:]
        return out

    def _send(self, payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        if n < 126:
            header = struct.pack("!BB", 0x81, 0x80 | n)
        elif n < 65536:
            header = struct.pack("!BBH", 0x81, 0x80 | 126, n)
        else:
            header = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
        self.sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _message(self) -> dict:
        message = b""
        while True:
            b1, b2 = struct.unpack("!BB", self._read(2))
            opcode, length = b1 & 0x0F, b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read(8))
            frame_mask = self._read(4) if b2 & 0x80 else b""
            data = self._read(length)
            if frame_mask:
                data = bytes(b ^ frame_mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise RuntimeError("remote-protocol websocket closed by the browser")
            if opcode in (0x1, 0x0):
                message += data
                if b1 & 0x80:
                    return json.loads(message.decode("utf-8"))

    def call(self, method: str, params: Optional[dict] = None) -> dict:
        self.next_id += 1
        mine = self.next_id
        self._send(json.dumps({"id": mine, "method": method, "params": params or {}}).encode("utf-8"))
        while True:
            reply = self._message()
            if reply.get("id") == mine:
                if reply.get("type") == "error" or ("error" in reply and reply.get("type") != "success"):
                    raise RuntimeError(f"{method}: {reply.get('error')} {reply.get('message', '')}".strip())
                return reply

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def perimeter_cookie(cookies: List[dict], host: str) -> str:
    pairs = [
        f"{c['name']}={c['value']}"
        for c in cookies
        if c.get("domain", "").lstrip(".") == host and c.get("name")
    ]
    return "; ".join(pairs)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class SignInWindow:
    def __init__(self, browser: Browser, home: Path, host: str, url: str):
        self.engine, self.binary, self.name = browser
        self.profile = home / f"browser-profile-{self.engine}"
        self.host = host
        self.url = url
        self.proc: Optional[subprocess.Popen] = None
        self.ws: Optional[WebSocket] = None
        self.port = 0

    def open(self, deadline: float) -> None:
        self.profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.engine == FIREFOX:
            (self.profile / "user.js").write_text(
                "\n".join(
                    f'user_pref("{k}", {v});'
                    for k, v in (
                        ("browser.shell.checkDefaultBrowser", "false"),
                        ("browser.aboutwelcome.enabled", "false"),
                        ("datareporting.policy.dataSubmissionEnabled", "false"),
                        ("toolkit.telemetry.reportingpolicy.firstRun", "false"),
                        ("browser.startup.homepage_override.mstone", '"ignore"'),
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            self.port = free_port()
            args = [
                self.binary,
                "-profile",
                str(self.profile),
                "-no-remote",
                "-new-instance",
                f"--remote-debugging-port={self.port}",
                self.url,
            ]
        else:
            port_file = self.profile / "DevToolsActivePort"
            if port_file.exists():
                port_file.unlink()
            args = [
                self.binary,
                f"--user-data-dir={self.profile}",
                "--remote-debugging-port=0",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                f"--app={self.url}",
            ]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        while time.monotonic() < deadline:
            self.ensure_running()
            try:
                if self.engine == FIREFOX:
                    self.ws = WebSocket(f"ws://127.0.0.1:{self.port}/session")
                    self.ws.call("session.new", {"capabilities": {}})
                    return
                parts = (self.profile / "DevToolsActivePort").read_text(encoding="utf-8").split()
                if len(parts) >= 2 and parts[0].isdigit():
                    self.ws = WebSocket(f"ws://127.0.0.1:{parts[0]}{parts[1]}")
                    return
            except (OSError, RuntimeError, ValueError):
                pass
            time.sleep(0.5)
        raise RuntimeError(f"timed out waiting for {self.name} to start")

    def ensure_running(self) -> None:
        if self.proc is not None and self.proc.poll() is not None:
            raise RuntimeError("the sign-in window closed before sign-in finished")

    def cookies(self) -> List[dict]:
        assert self.ws is not None
        if self.engine == FIREFOX:
            reply = self.ws.call("storage.getCookies", {"filter": {"domain": self.host}})
            return [
                {
                    "name": c.get("name"),
                    "value": (c.get("value") or {}).get("value", ""),
                    "domain": c.get("domain", ""),
                }
                for c in reply.get("result", {}).get("cookies", [])
                if (c.get("value") or {}).get("type") == "string"
            ]
        return self.ws.call("Storage.getCookies").get("result", {}).get("cookies", [])

    def close(self) -> None:
        if self.ws is not None:
            self.ws.close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def browser_sign_in(browser: Browser, home: Path, host: str, url: str, timeout_secs: int) -> str:
    deadline = time.monotonic() + timeout_secs
    window = SignInWindow(browser, home, host, url)
    try:
        window.open(deadline)
        tried: Set[str] = set()
        while time.monotonic() < deadline:
            window.ensure_running()
            try:
                cookie = perimeter_cookie(window.cookies(), host)
            except (OSError, RuntimeError, ValueError):
                cookie = ""
            if cookie and cookie not in tried:
                tried.add(cookie)
                if accepted(session_status(cookie, url)):
                    return cookie
            time.sleep(1.0)
        raise RuntimeError("timed out waiting for the SSO sign-in to finish")
    finally:
        window.close()


def firefox_profile_sign_in(
    binary: str,
    profile: FirefoxProfile,
    host: str,
    probe_path: str,
    url: str,
    timeout_secs: int,
) -> str:
    deadline = time.monotonic() + timeout_secs
    tried: Set[str] = set()
    initial = read_firefox_profile_cookies(profile.path, host, probe_path)
    if initial:
        if accepted(session_status(initial, url)):
            return initial
        tried.add(initial)

    subprocess.Popen(
        [binary, "--profile", str(profile.path), "--new-tab", url],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    while time.monotonic() < deadline:
        time.sleep(0.5)
        cookie = read_firefox_profile_cookies(profile.path, host, probe_path)
        if cookie and cookie not in tried:
            tried.add(cookie)
            if accepted(session_status(cookie, url)):
                return cookie
    raise RuntimeError(f"timed out waiting for SSO sign-in in Firefox profile {profile.label()}")


def harvest_firefox_cookie(
    perimeter: str,
    probe_path: str,
    firefox_profile_hint: Optional[str] = None,
    timeout: float = 3.0,
) -> Optional[str]:
    browser, _ = find_browser()
    if browser is None or browser[0] != FIREFOX:
        return None
    _, host = normalize_perimeter(perimeter)
    prof = find_firefox_profile(host, firefox_profile_hint)
    if prof is None:
        return None
    cookie = read_firefox_profile_cookies(prof.path, host, probe_path)
    if not cookie:
        return None
    url = probe_url(perimeter, probe_path)
    if accepted(session_status(cookie, url, timeout=timeout)):
        return cookie
    return None


def take_lock(home: Path):
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(home / "sign-in.lock", "a")  # noqa: SIM115
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        return None
    return lock


def _run_login(
    home: Path,
    perimeter: str,
    probe_path: str,
    timeout: int,
    force: bool,
    firefox_profile_hint: Optional[str] = None,
) -> int:
    base, host = normalize_perimeter(perimeter)
    scheme = urllib.parse.urlparse(base).scheme or "https"
    url = probe_url(perimeter, probe_path)
    cookie_file = home / "session-cookie"
    cached = read_first_line(cookie_file)
    if cached and not force and accepted(session_status(cached, url)):
        say("session", "valid", "already signed in")
        return 0
    browser, note = find_browser()
    if browser is None:
        say("session", "failed", note)
        return 1

    ff_profile = find_firefox_profile(host, firefox_profile_hint) if browser[0] == FIREFOX else None
    if ff_profile is not None and not force:
        harvested = read_firefox_profile_cookies(ff_profile.path, host, probe_path)
        if harvested and accepted(session_status(harvested, url)):
            write_private(cookie_file, harvested)
            say("session", "valid", f"harvested from Firefox profile {ff_profile.label()} -> {cookie_file}")
            return 0

    try:
        if ff_profile is not None and sessionstore_allows_cookies(ff_profile.path, scheme=scheme):
            say(
                "browser",
                "opening",
                f"{browser[2]} ({note}, profile: {ff_profile.label()}); complete sign-in there ({timeout}s)",
            )
            cookie = firefox_profile_sign_in(browser[1], ff_profile, host, probe_path, url, timeout)
        else:
            say("browser", "opening", f"{browser[2]} ({note}); complete sign-in there ({timeout}s)")
            cookie = browser_sign_in(browser, home, host, url, timeout)
    except RuntimeError as exc:
        say("session", "failed", str(exc))
        return 1
    write_private(cookie_file, cookie)
    say("session", "valid", f"saved to {cookie_file}")
    return 0


def _detached_python_env() -> Dict[str, str]:
    env = os.environ.copy()
    pkg_parent = str(Path(__file__).resolve().parents[1])
    existing = env.get("PYTHONPATH", "")
    parts = [p for p in existing.split(os.pathsep) if p]
    if pkg_parent not in parts:
        env["PYTHONPATH"] = os.pathsep.join([pkg_parent, *parts]) if parts else pkg_parent
    return env


def spawn_detached_login(
    home: Path,
    perimeter: str,
    probe_path: str,
    timeout: int = 180,
    force: bool = True,
    firefox_profile: Optional[str] = None,
) -> bool:
    lock = take_lock(home)
    if lock is None:
        return True
    try:
        browser, _ = find_browser()
        if browser is None:
            return False
        log_fd = os.open(str(home / "sign-in.log"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            cmd = [
                sys.executable,
                "-m",
                "ava_mcp",
                "--state-dir",
                str(home),
                "login",
                "--perimeter",
                perimeter,
                "--probe-path",
                probe_path,
                "--timeout",
                str(timeout),
                "--inherited-lock-fd",
                str(lock.fileno()),
            ]
            if force:
                cmd.append("--force")
            if firefox_profile:
                cmd.extend(["--firefox-profile", firefox_profile])
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_fd,
                stderr=log_fd,
                pass_fds=(lock.fileno(),),
                env=_detached_python_env(),
                start_new_session=True,
            )
        finally:
            os.close(log_fd)
        return True
    finally:
        lock.close()


def ensure_session(
    home: Path,
    perimeter: str,
    probe_path: str,
    wait_secs: int,
    firefox_profile: Optional[str] = None,
) -> Optional[str]:
    url = probe_url(perimeter, probe_path)
    cookie_file = home / "session-cookie"
    cached = read_first_line(cookie_file)
    if cached and accepted(session_status(cached, url, timeout=3.0)):
        return cached

    harvested = harvest_firefox_cookie(perimeter, probe_path, firefox_profile_hint=firefox_profile, timeout=3.0)
    if harvested:
        write_private(cookie_file, harvested)
        return harvested

    if os.environ.get("AVA_MCP_AUTO_SIGN_IN", os.environ.get("AVA_AUTO_SIGN_IN", "1")) == "0":
        return None

    if not spawn_detached_login(
        home,
        perimeter,
        probe_path,
        timeout=180,
        force=True,
        firefox_profile=firefox_profile,
    ):
        return None

    last_checked = cached
    deadline = time.monotonic() + max(0, wait_secs)
    while time.monotonic() < deadline:
        time.sleep(0.25)
        fresh = read_first_line(cookie_file)
        if fresh and fresh != last_checked:
            last_checked = fresh
            if accepted(session_status(fresh, url, timeout=3.0)):
                return fresh
        probe_lock = take_lock(home)
        if probe_lock is not None:
            probe_lock.close()
            final = read_first_line(cookie_file)
            if final and final != last_checked and accepted(session_status(final, url, timeout=3.0)):
                return final
            break
    return None


def cmd_login(args: argparse.Namespace) -> int:
    try:
        perimeter = resolve_perimeter(args.perimeter)
    except ValueError as exc:
        print(f"ava-mcp: {exc}", file=sys.stderr)
        return 2
    probe_path = resolve_probe_path(args.probe_path)
    home = state_dir(args.state_dir)
    if args.detach:
        if not spawn_detached_login(
            home,
            perimeter,
            probe_path,
            args.timeout,
            args.force,
            firefox_profile=args.firefox_profile,
        ):
            say("session", "failed", "could not start browser sign-in")
            return 1
        say("browser", "opening", f"in the background; progress in {home / 'sign-in.log'}")
        return 0
    if args.inherited_lock_fd is not None:
        try:
            return _run_login(
                home,
                perimeter,
                probe_path,
                args.timeout,
                args.force,
                firefox_profile_hint=args.firefox_profile,
            )
        finally:
            try:
                os.close(args.inherited_lock_fd)
            except OSError:
                pass
    lock = take_lock(home)
    if lock is None:
        say("session", "pending", "a sign-in is already in progress")
        return 0
    try:
        return _run_login(
            home,
            perimeter,
            probe_path,
            args.timeout,
            args.force,
            firefox_profile_hint=args.firefox_profile,
        )
    finally:
        lock.close()


def _parse_basic_check(spec: str) -> Tuple[str, str]:
    if ":" not in spec:
        raise ValueError(f"invalid --basic-check {spec!r}; expected NAME:PROBE_PATH")
    name, path = spec.split(":", 1)
    name = name.strip()
    path = path.strip()
    if not name or not path:
        raise ValueError(f"invalid --basic-check {spec!r}; expected NAME:PROBE_PATH")
    return name, path


def cmd_status(args: argparse.Namespace) -> int:
    try:
        perimeter = resolve_perimeter(args.perimeter)
        basic_checks = [_parse_basic_check(spec) for spec in (args.basic_check or [])]
    except ValueError as exc:
        print(f"ava-mcp: {exc}", file=sys.stderr)
        return 2
    probe_path = resolve_probe_path(args.probe_path)
    home = state_dir(args.state_dir)
    _, host = normalize_perimeter(perimeter)
    url = probe_url(perimeter, probe_path)
    cookie = read_first_line(home / "session-cookie")
    code = session_status(cookie, url)
    if not cookie:
        say("session", "missing")
    elif code == 0:
        say("session", "unreachable", f"no answer from {host}")
    elif refused(code):
        say("session", "expired", f"http {code}")
    elif code == 200:
        say("session", "valid", url)
    else:
        say("session", "valid", f"{url} answered http {code}")
    browser, note = find_browser()
    say("browser", browser[2] if browser else "none", note)
    if browser and browser[0] == FIREFOX:
        ff_profile = find_firefox_profile(host, args.firefox_profile)
        if ff_profile is not None:
            state_note = "running" if ff_profile.running else "stopped"
            say("firefox-profile", ff_profile.label(), f"[{ff_profile.path}] ({state_note})")
        else:
            say("firefox-profile", "isolated", f"[{home / 'browser-profile-firefox'}]")
    for name, check_path in basic_checks:
        kf = Path(os.path.expanduser(name)) if "/" in name else (home / f"{name}.basic")
        label = Path(name).stem if "/" in name else name
        basic = read_first_line(kf)
        if not basic:
            say(f"{label}-keys", "missing")
        elif accepted(code):
            p_url = probe_url(perimeter, check_path)
            st, _ = http_status(p_url, {"Cookie": cookie, "Authorization": f"Basic {basic}"})
            if st == 200:
                say(f"{label}-keys", "valid", p_url)
            elif st in (401, 403):
                say(f"{label}-keys", "rejected", f"http {st}")
            else:
                say(f"{label}-keys", "unchecked", f"http {st or 'unreachable'}")
        else:
            say(f"{label}-keys", "set", "(sign in first to verify)")
    return 0 if accepted(code) else 1


def cmd_keys(args: argparse.Namespace) -> int:
    name = args.name.strip()
    if not KEY_NAME_RE.match(name):
        print(f"ava-mcp: invalid key name {name!r} (use letters, digits, ., _, -)", file=sys.stderr)
        return 2
    home = state_dir(args.state_dir)
    if sys.stdin.isatty():
        pub_hint = f" ({args.public_prefix}…)" if args.public_prefix else ""
        sec_hint = f" ({args.secret_prefix}…, hidden)" if args.secret_prefix else " (hidden)"
        public = input(f"{name} public key / username{pub_hint}: ").strip()
        secret = getpass.getpass(f"{name} secret key / password{sec_hint}: ").strip()
    else:
        lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
        public, secret = (lines + ["", ""])[:2]
    if not public or not secret:
        say(f"{name}-keys", "refused", "expected non-empty public key and secret key")
        return 1
    if args.public_prefix and not public.startswith(args.public_prefix):
        say(f"{name}-keys", "refused", f"expected public key starting with {args.public_prefix}")
        return 1
    if args.secret_prefix and not secret.startswith(args.secret_prefix):
        say(f"{name}-keys", "refused", f"expected secret key starting with {args.secret_prefix}")
        return 1
    basic = base64.b64encode(f"{public}:{secret}".encode("utf-8")).decode("ascii")
    dest = home / f"{name}.basic"
    write_private(dest, basic)
    say(f"{name}-keys", "saved", str(dest))
    return 0


def cmd_logout(args: argparse.Namespace) -> int:
    home = state_dir(args.state_dir)
    cookie_file = home / "session-cookie"
    if cookie_file.exists():
        cookie_file.unlink()
    for profile in home.glob("browser-profile*"):
        shutil.rmtree(profile, ignore_errors=True)
    say("session", "cleared", "saved basic key files are kept")
    return 0


def build_headers_payload(
    cookie: str,
    basic_file: Optional[str] = None,
    bearer_env: Optional[str] = None,
) -> dict:
    headers = {"Cookie": cookie}
    if basic_file:
        expanded = Path(os.path.expanduser(basic_file))
        basic = read_first_line(expanded)
        if not basic:
            raise RuntimeError(f"missing Basic auth key file: {expanded}")
        headers["Authorization"] = f"Basic {basic}"
    elif bearer_env:
        token = os.environ.get(bearer_env, "").strip()
        if not token:
            raise RuntimeError(f"missing bearer token env var: {bearer_env}")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def cmd_headers(args: argparse.Namespace) -> int:
    try:
        perimeter = resolve_perimeter(args.perimeter)
    except ValueError as exc:
        print(f"ava-mcp: {exc}", file=sys.stderr)
        return 2
    probe_path = resolve_probe_path(args.probe_path)
    home = state_dir(args.state_dir)
    if args.basic_file:
        expanded = Path(os.path.expanduser(args.basic_file))
        if not read_first_line(expanded):
            print(f"ava-mcp: missing Basic auth key file: {expanded} (run `ava-mcp keys`)", file=sys.stderr)
            return 1
    cookie = ensure_session(
        home,
        perimeter,
        probe_path,
        args.wait,
        firefox_profile=args.firefox_profile,
    )
    if not cookie:
        print(f"ava-mcp: no valid session for {perimeter}; run `ava-mcp login`", file=sys.stderr)
        return 1
    try:
        payload = build_headers_payload(cookie, basic_file=args.basic_file, bearer_env=args.bearer_env)
    except RuntimeError as exc:
        print(f"ava-mcp: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(payload), flush=True)
    return 0


def format_cookie_env_value(cookie: str, fmt: str) -> str:
    if fmt == "json-header":
        return json.dumps({"Cookie": cookie})
    return cookie


def _terminate_child(proc: subprocess.Popen, grace_secs: float = 5.0) -> int:
    if proc.poll() is not None:
        return int(proc.returncode)
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        return int(proc.wait(timeout=grace_secs))
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        return int(proc.wait())


def _run_watched_child(
    command: List[str],
    cookie_file: Path,
    active_cookie: str,
    url: str,
    poll_interval: float = 5.0,
    probe_interval: float = 60.0,
) -> int:
    proc = subprocess.Popen(command)
    stop_requested = False

    def _forward_signal(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True
        if proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    prev_term = signal.signal(signal.SIGTERM, _forward_signal)
    prev_int = signal.signal(signal.SIGINT, _forward_signal)
    last_probe = time.monotonic()
    try:
        while True:
            try:
                return int(proc.wait(timeout=poll_interval))
            except subprocess.TimeoutExpired:
                pass
            if stop_requested:
                return _terminate_child(proc)
            disk_cookie = read_first_line(cookie_file)
            if disk_cookie != active_cookie:
                _terminate_child(proc)
                return 0 if disk_cookie else 1
            now = time.monotonic()
            if probe_interval > 0 and (now - last_probe) >= probe_interval:
                last_probe = now
                if refused(session_status(active_cookie, url, timeout=3.0)):
                    _terminate_child(proc)
                    return 1
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def cmd_exec(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("ava-mcp exec: missing command after --", file=sys.stderr)
        return 2
    try:
        perimeter = resolve_perimeter(args.perimeter)
    except ValueError as exc:
        print(f"ava-mcp: {exc}", file=sys.stderr)
        return 2
    probe_path = resolve_probe_path(args.probe_path)
    home = state_dir(args.state_dir)
    cookie = ensure_session(
        home,
        perimeter,
        probe_path,
        args.wait,
        firefox_profile=args.firefox_profile,
    )
    if not cookie:
        print(f"ava-mcp: no valid session for {perimeter}; run `ava-mcp login`", file=sys.stderr)
        return 1
    for var in args.unset_env or []:
        os.environ.pop(var, None)
    if args.cookie_env:
        os.environ[args.cookie_env] = format_cookie_env_value(cookie, args.cookie_format)
    if getattr(args, "watch_cookie", False):
        return _run_watched_child(command, home / "session-cookie", cookie, probe_url(perimeter, probe_path))
    os.execvp(command[0], command)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ava-mcp",
        description="AWS Verified Access OAuth cookie manager and generic MCP launcher.",
    )
    parser.add_argument("--state-dir", default=None, help="Directory for session cookie and saved Basic key files")
    sub = parser.add_subparsers(dest="cmd")

    def add_perimeter_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--perimeter",
            default=None,
            help="AVA perimeter base URL (or set AVA_MCP_PERIMETER)",
        )
        p.add_argument(
            "--probe-path",
            default=None,
            help="Health probe path (or set AVA_MCP_PROBE_PATH; default: /)",
        )
        p.add_argument(
            "--firefox-profile",
            default=None,
            help="Firefox profile path, display name, or email/domain match (or set AVA_MCP_FIREFOX_PROFILE)",
        )

    p_login = sub.add_parser("login", help="sign in via browser and save the AVA session cookie")
    add_perimeter_args(p_login)
    p_login.add_argument("--force", action="store_true", help="re-authenticate even if cached session is valid")
    p_login.add_argument("--detach", action="store_true", help="run browser sign-in in the background")
    p_login.add_argument("--timeout", type=int, default=180, help="sign-in timeout in seconds")
    p_login.add_argument("--inherited-lock-fd", type=int, default=None, help=argparse.SUPPRESS)

    p_status = sub.add_parser("status", help="check AVA session cookie, browser, and optional Basic key files")
    add_perimeter_args(p_status)
    p_status.add_argument(
        "--basic-check",
        action="append",
        default=[],
        metavar="NAME:PROBE_PATH",
        help="Verify <state-dir>/NAME.basic (or path) against PROBE_PATH (repeatable)",
    )

    p_keys = sub.add_parser("keys", help="save a base64-encoded Basic auth key pair to <state-dir>/<name>.basic")
    p_keys.add_argument("--name", required=True, help="Credential name (saved as <name>.basic)")
    p_keys.add_argument("--public-prefix", default=None, help="Optional required prefix for public key / username")
    p_keys.add_argument("--secret-prefix", default=None, help="Optional required prefix for secret key / password")

    sub.add_parser("logout", help="clear saved AVA session cookie and isolated browser profiles")

    p_headers = sub.add_parser("headers", help="emit JSON headers for HTTP MCP headersHelper")
    add_perimeter_args(p_headers)
    p_headers.add_argument("--basic-file", default=None, help="Path to base64 Basic auth key file")
    p_headers.add_argument("--bearer-env", default=None, help="Env var holding a Bearer token")
    p_headers.add_argument("--wait", type=int, default=6, help="Seconds to wait for background sign-in (default: 6)")

    p_exec = sub.add_parser("exec", help="inject AVA session cookie into env and exec a stdio MCP server")
    add_perimeter_args(p_exec)
    p_exec.add_argument("--cookie-env", required=True, help="Env var to receive the session cookie")
    p_exec.add_argument("--cookie-format", choices=("json-header", "raw"), default="json-header")
    p_exec.add_argument("--unset-env", action="append", default=[], help="Env var to unset before exec (repeatable)")
    p_exec.add_argument("--wait", type=int, default=20, help="Seconds to wait for background sign-in (default: 20)")
    p_exec.add_argument(
        "--watch-cookie",
        action="store_true",
        help="Supervise child and exit when the saved session cookie rotates or expires",
    )
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command to exec (preceded by --)")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "login": cmd_login,
        "status": cmd_status,
        "keys": cmd_keys,
        "logout": cmd_logout,
        "headers": cmd_headers,
        "exec": cmd_exec,
    }
    if not args.cmd:
        parser.print_help()
        return 2
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
