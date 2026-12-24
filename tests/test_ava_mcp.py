#!/usr/bin/env python3
"""Unit tests for ava_mcp (no browser or network calls)."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ava_mcp import cli as ava_mcp  # noqa: E402


def encode_mozlz4_literals(payload: bytes) -> bytes:
    """Encode raw bytes as a valid single-literal-run mozLz40 stream."""
    n = len(payload)
    out = bytearray(b"mozLz40\x00")
    out.extend(struct.pack("<I", n))
    if n == 0:
        return bytes(out)
    if n < 15:
        out.append(n << 4)
    else:
        out.append(15 << 4)
        rem = n - 15
        while rem >= 255:
            out.append(255)
            rem -= 255
        out.append(rem)
    out.extend(payload)
    return bytes(out)


def create_cookies_db(
    db_path: Path,
    rows: list[tuple[str, str, str, str, int]],
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE moz_cookies ("
            "id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER"
            ")"
        )
        conn.executemany(
            "INSERT INTO moz_cookies (name, value, host, path, expiry) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


class TestAvaMcp(unittest.TestCase):
    def test_probe_url_normalization(self) -> None:
        self.assertEqual(
            ava_mcp.probe_url("https://staff.example.com/", "/ops/grafana/api/health"),
            "https://staff.example.com/ops/grafana/api/health",
        )
        self.assertEqual(
            ava_mcp.probe_url("https://staff.example.com", "ops/service/api/health"),
            "https://staff.example.com/ops/service/api/health",
        )

    def test_resolve_perimeter_and_probe_path_env_fallbacks(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "AVA_MCP_PERIMETER"):
                ava_mcp.resolve_perimeter(None)
            self.assertEqual(ava_mcp.resolve_probe_path(None), "/")

        with mock.patch.dict(
            os.environ,
            {
                "AVA_MCP_PERIMETER": "https://staff.example.com",
                "AVA_MCP_PROBE_PATH": "/ops/grafana/api/health",
                "AVA_MCP_STATE_DIR": "/tmp/custom-ava-state",
            },
            clear=True,
        ):
            self.assertEqual(ava_mcp.resolve_perimeter(None), "https://staff.example.com")
            self.assertEqual(ava_mcp.resolve_probe_path(None), "/ops/grafana/api/health")
            self.assertEqual(ava_mcp.state_dir(), Path("/tmp/custom-ava-state"))

    def test_missing_perimeter_exits_2(self) -> None:
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(sys, "stderr", stderr):
            rc = ava_mcp.main(["status"])
        self.assertEqual(rc, 2)
        self.assertIn("AVA_MCP_PERIMETER", stderr.getvalue())

    def test_perimeter_cookie_filters_host(self) -> None:
        cookies = [
            {"name": "IDCSessionToken", "value": "tok123", "domain": ".staff.example.com"},
            {"name": "other", "value": "nope", "domain": "other.test"},
        ]
        self.assertEqual(
            ava_mcp.perimeter_cookie(cookies, "staff.example.com"),
            "IDCSessionToken=tok123",
        )

    def test_format_cookie_env_value(self) -> None:
        self.assertEqual(
            json.loads(ava_mcp.format_cookie_env_value("IDCSessionToken=abc", "json-header")),
            {"Cookie": "IDCSessionToken=abc"},
        )
        self.assertEqual(
            ava_mcp.format_cookie_env_value("IDCSessionToken=abc", "raw"),
            "IDCSessionToken=abc",
        )

    def test_write_private_atomic_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "nested" / "session-cookie"
            ava_mcp.write_private(dest, "IDCSessionToken=first")
            self.assertEqual(ava_mcp.read_first_line(dest), "IDCSessionToken=first")
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)

            ava_mcp.write_private(dest, "IDCSessionToken=second")
            self.assertEqual(ava_mcp.read_first_line(dest), "IDCSessionToken=second")
            leftovers = [p for p in dest.parent.iterdir() if p.name != "session-cookie"]
            self.assertEqual(leftovers, [])

    def test_read_mozlz4_literals_and_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            large_json = json.dumps({"cookies": [{"name": "IDCSessionToken", "value": "x" * 600}]}).encode("utf-8")
            p = Path(tmp) / "recovery.jsonlz4"
            p.write_bytes(encode_mozlz4_literals(large_json))
            self.assertEqual(ava_mcp.read_mozlz4(p), large_json)

            match_stream = bytearray(b"mozLz40\x00")
            match_stream.extend(struct.pack("<I", 12))
            match_stream.append((4 << 4) | 4)
            match_stream.extend(b"ABCD")
            match_stream.extend(struct.pack("<H", 4))
            p_match = Path(tmp) / "match.jsonlz4"
            p_match.write_bytes(bytes(match_stream))
            self.assertEqual(ava_mcp.read_mozlz4(p_match), b"ABCDABCDABCD")

            p_bad = Path(tmp) / "bad.jsonlz4"
            p_bad.write_bytes(b"notmozlz4")
            with self.assertRaises(ValueError):
                ava_mcp.read_mozlz4(p_bad)

    def test_read_firefox_profile_cookies_combines_sqlite_and_sessionstore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp)
            now = int(time.time())
            future_ms = (now + 3600) * 1000
            expired_sec = now - 60

            create_cookies_db(
                prof / "cookies.sqlite",
                [
                    ("scoped_tok", "st1", "staff.example.com", "/ops/service", future_ms),
                    ("expired_tok", "old", "staff.example.com", "/", expired_sec),
                    ("persist_root", "pr1", ".staff.example.com", "/", future_ms),
                    ("other_host", "no", "example.org", "/", future_ms),
                ],
            )
            ss_dir = prof / "sessionstore-backups"
            ss_dir.mkdir()
            recovery_payload = json.dumps(
                {
                    "cookies": [
                        {
                            "host": "staff.example.com",
                            "name": "IDCSessionToken",
                            "value": "ava_live_tok",
                            "path": "/",
                        }
                    ]
                }
            ).encode("utf-8")
            (ss_dir / "recovery.jsonlz4").write_bytes(encode_mozlz4_literals(recovery_payload))

            grafana_cookie = ava_mcp.read_firefox_profile_cookies(
                prof, "staff.example.com", "/ops/grafana/api/health"
            )
            self.assertEqual(grafana_cookie, "persist_root=pr1; IDCSessionToken=ava_live_tok")

            service_cookie = ava_mcp.read_firefox_profile_cookies(
                prof, "staff.example.com", "/ops/service/api/health"
            )
            self.assertEqual(
                service_cookie,
                "scoped_tok=st1; persist_root=pr1; IDCSessionToken=ava_live_tok",
            )

    def test_find_firefox_profile_selects_matching_profile_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff_root = Path(tmp)
            profiles_dir = ff_root / "Profiles"
            pg_dir = ff_root / "Profile Groups"
            profiles_dir.mkdir()
            pg_dir.mkdir()

            orig = profiles_dir / "aaaa1111.default-release"
            other = profiles_dir / "bbbb2222.Profile 1"
            corp = profiles_dir / "cccc3333.Profile 2"
            for d in (orig, other, corp):
                d.mkdir()

            (orig / "signedInUser.json").write_text(
                json.dumps({"accountData": {"email": "personal@personal.test"}}), encoding="utf-8"
            )
            create_cookies_db(
                orig / "cookies.sqlite",
                [("_ga", "1", ".example.com", "/", int(time.time() + 3600) * 1000)],
            )

            (corp / "signedInUser.json").write_text(
                json.dumps({"accountData": {"email": "alice@example.com"}}), encoding="utf-8"
            )

            (ff_root / "profiles.ini").write_text(
                "[Profile0]\n"
                "Name=default-release\n"
                "IsRelative=1\n"
                "Path=Profiles/cccc3333.Profile 2\n"
                "StoreID=deadbeef\n",
                encoding="utf-8",
            )

            pg_conn = sqlite3.connect(str(pg_dir / "deadbeef.sqlite"))
            try:
                pg_conn.execute("CREATE TABLE Profiles (id INTEGER PRIMARY KEY, path TEXT, name TEXT)")
                pg_conn.executemany(
                    "INSERT INTO Profiles (id, path, name) VALUES (?, ?, ?)",
                    [
                        (1, "Profiles/aaaa1111.default-release", "Original profile"),
                        (2, "Profiles/bbbb2222.Profile 1", "Side Project"),
                        (3, "Profiles/cccc3333.Profile 2", "Example Corp"),
                    ],
                )
                pg_conn.commit()
            finally:
                pg_conn.close()

            matched_explicit = ava_mcp.find_firefox_profile(
                "staff.example.com", hint="example.com", roots=[ff_root]
            )
            self.assertIsNotNone(matched_explicit)
            assert matched_explicit is not None
            self.assertEqual(matched_explicit.path, corp.resolve())
            self.assertEqual(matched_explicit.display_name, "Example Corp")
            self.assertEqual(matched_explicit.fxa_email, "alice@example.com")

            matched_auto = ava_mcp.find_firefox_profile("staff.example.com", hint=None, roots=[ff_root])
            self.assertIsNotNone(matched_auto)
            assert matched_auto is not None
            self.assertEqual(matched_auto.path, corp.resolve())

            shutil.rmtree(corp)
            pg_conn = sqlite3.connect(str(pg_dir / "deadbeef.sqlite"))
            try:
                pg_conn.execute("DELETE FROM Profiles WHERE id = 3")
                pg_conn.commit()
            finally:
                pg_conn.close()
            self.assertIsNone(
                ava_mcp.find_firefox_profile("staff.example.com", hint="example.com", roots=[ff_root])
            )

    def test_find_browser_prefers_official_firefox_on_darwin(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVA_MCP_BROWSER", None)
            with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(
                ava_mcp, "mac_default_bundle", return_value="com.google.chrome"
            ), mock.patch.object(
                ava_mcp,
                "mac_app_binary",
                side_effect=lambda b: "/Applications/Firefox.app/Contents/MacOS/firefox"
                if b == "org.mozilla.firefox"
                else "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ):
                browser, note = ava_mcp.find_browser()
        self.assertEqual(browser, ("firefox", "/Applications/Firefox.app/Contents/MacOS/firefox", "Firefox"))
        self.assertEqual(note, "official Firefox")

    def test_sessionstore_allows_cookies_respects_privacy_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp)
            self.assertTrue(ava_mcp.sessionstore_allows_cookies(prof, "https"))
            (prof / "prefs.js").write_text('user_pref("browser.sessionstore.privacy_level", 1);\n', encoding="utf-8")
            self.assertFalse(ava_mcp.sessionstore_allows_cookies(prof, "https"))
            self.assertTrue(ava_mcp.sessionstore_allows_cookies(prof, "http"))
            (prof / "user.js").write_text('user_pref("browser.sessionstore.privacy_level", 0);\n', encoding="utf-8")
            self.assertTrue(ava_mcp.sessionstore_allows_cookies(prof, "https"))

    def test_ensure_session_passive_harvest_skips_detached_login(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            with mock.patch.object(ava_mcp, "harvest_firefox_cookie", return_value="IDCSessionToken=harvested"), mock.patch.object(
                ava_mcp, "spawn_detached_login"
            ) as mock_spawn:
                cookie = ava_mcp.ensure_session(
                    state,
                    "https://staff.example.com",
                    "/ops/grafana/api/health",
                    wait_secs=5,
                    firefox_profile="example.com",
                )
            self.assertEqual(cookie, "IDCSessionToken=harvested")
            self.assertEqual(ava_mcp.read_first_line(state / "session-cookie"), "IDCSessionToken=harvested")
            mock_spawn.assert_not_called()

    def test_firefox_profile_sign_in_opens_new_tab_and_captures_flushed_cookie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prof_dir = Path(tmp) / "cccc3333.Profile 2"
            ss_dir = prof_dir / "sessionstore-backups"
            ss_dir.mkdir(parents=True)
            profile = ava_mcp.FirefoxProfile(
                path=prof_dir,
                display_name="Example Corp",
                fxa_email="alice@example.com",
                running=True,
            )

            (ss_dir / "recovery.jsonlz4").write_bytes(
                encode_mozlz4_literals(
                    json.dumps(
                        {
                            "cookies": [
                                {"host": "staff.example.com", "name": "IDCSessionToken", "value": "stale", "path": "/"}
                            ]
                        }
                    ).encode("utf-8")
                )
            )

            popen_calls = []

            def fake_popen(cmd, **kwargs):
                popen_calls.append((cmd, kwargs))
                (ss_dir / "recovery.jsonlz4").write_bytes(
                    encode_mozlz4_literals(
                        json.dumps(
                            {
                                "cookies": [
                                    {
                                        "host": "staff.example.com",
                                        "name": "IDCSessionToken",
                                        "value": "fresh_tok",
                                        "path": "/",
                                    }
                                ]
                            }
                        ).encode("utf-8")
                    )
                )
                return mock.MagicMock()

            def fake_status(cookie: str, url: str, timeout: float = 5.0) -> int:
                return 200 if cookie == "IDCSessionToken=fresh_tok" else 303

            with mock.patch.object(ava_mcp.subprocess, "Popen", side_effect=fake_popen), mock.patch.object(
                ava_mcp, "session_status", side_effect=fake_status
            ), mock.patch.object(ava_mcp.time, "sleep"):
                cookie = ava_mcp.firefox_profile_sign_in(
                    "/Applications/Firefox.app/Contents/MacOS/firefox",
                    profile,
                    "staff.example.com",
                    "/ops/grafana/api/health",
                    "https://staff.example.com/ops/grafana/api/health",
                    timeout_secs=10,
                )

            self.assertEqual(cookie, "IDCSessionToken=fresh_tok")
            self.assertEqual(len(popen_calls), 1)
            self.assertEqual(
                popen_calls[0][0],
                [
                    "/Applications/Firefox.app/Contents/MacOS/firefox",
                    "--profile",
                    str(prof_dir),
                    "--new-tab",
                    "https://staff.example.com/ops/grafana/api/health",
                ],
            )
            self.assertTrue(popen_calls[0][1].get("start_new_session"))

    def test_spawn_detached_login_uses_popen_module_not_fork(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            captured = {}

            def fake_popen(cmd, **kwargs):
                captured["cmd"] = cmd
                captured["kwargs"] = kwargs
                return mock.MagicMock()

            with mock.patch.object(
                ava_mcp, "find_browser", return_value=(("firefox", "/usr/bin/firefox", "firefox"), "official Firefox")
            ), mock.patch.object(ava_mcp.subprocess, "Popen", side_effect=fake_popen), mock.patch.object(
                os, "fork", side_effect=AssertionError("os.fork must not be called")
            ):
                ok = ava_mcp.spawn_detached_login(
                    home,
                    "https://staff.example.com",
                    "/ops/grafana/api/health",
                    timeout=120,
                    force=True,
                    firefox_profile="example.com",
                )

            self.assertTrue(ok)
            self.assertEqual(captured["cmd"][:3], [sys.executable, "-m", "ava_mcp"])
            self.assertIn("login", captured["cmd"])
            self.assertIn("--inherited-lock-fd", captured["cmd"])
            self.assertIn("--firefox-profile", captured["cmd"])
            self.assertIn("example.com", captured["cmd"])
            self.assertTrue(captured["kwargs"].get("start_new_session"))
            self.assertEqual(len(captured["kwargs"].get("pass_fds", ())), 1)
            child_env = captured["kwargs"].get("env") or {}
            pkg_parent = str(Path(ava_mcp.__file__).resolve().parents[1])
            self.assertIn(pkg_parent, child_env.get("PYTHONPATH", "").split(os.pathsep))

    def test_detached_python_env_resolves_module_without_ambient_pythonpath(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTHONPATH", None)
            env = ava_mcp._detached_python_env()
        proc = subprocess.run(
            [sys.executable, "-m", "ava_mcp", "--help"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("ava-mcp", proc.stdout)

    def test_keys_and_status_basic_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stdin = io.StringIO("pk-demo-123\nsk-demo-456\n")
            stdout = io.StringIO()
            with mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", stdout):
                rc = ava_mcp.main(
                    [
                        "--state-dir",
                        tmp,
                        "keys",
                        "--name",
                        "svc-staging",
                        "--public-prefix",
                        "pk-demo-",
                        "--secret-prefix",
                        "sk-demo-",
                    ]
                )
            self.assertEqual(rc, 0)
            expected = base64.b64encode(b"pk-demo-123:sk-demo-456").decode("ascii")
            self.assertEqual(ava_mcp.read_first_line(Path(tmp) / "svc-staging.basic"), expected)

            ava_mcp.write_private(Path(tmp) / "session-cookie", "IDCSessionToken=ok")
            status_out = io.StringIO()
            with mock.patch.object(ava_mcp, "session_status", return_value=200), mock.patch.object(
                ava_mcp, "http_status", return_value=(200, b"{}")
            ), mock.patch.object(
                ava_mcp, "find_browser", return_value=(("firefox", "/usr/bin/firefox", "firefox"), "official Firefox")
            ), mock.patch.object(
                ava_mcp, "find_firefox_profile", return_value=None
            ), mock.patch.object(
                sys, "stdout", status_out
            ):
                rc_status = ava_mcp.main(
                    [
                        "--state-dir",
                        tmp,
                        "status",
                        "--perimeter",
                        "https://staff.example.com",
                        "--basic-check",
                        "svc-staging:/ops/svc/api/projects",
                    ]
                )
            self.assertEqual(rc_status, 0)
            self.assertIn("svc-staging-keys: valid https://staff.example.com/ops/svc/api/projects", status_out.getvalue())

    def test_headers_with_basic_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            basic_path = Path(tmp) / "svc-staging.basic"
            encoded = base64.b64encode(b"pk-test:sk-test").decode("ascii")
            basic_path.write_text(encoded + "\n", encoding="utf-8")

            stdout = io.StringIO()
            with mock.patch.object(ava_mcp, "ensure_session", return_value="IDCSessionToken=xyz") as mock_ensure, mock.patch.object(
                sys, "stdout", stdout
            ):
                rc = ava_mcp.main(
                    [
                        "--state-dir",
                        tmp,
                        "headers",
                        "--perimeter",
                        "https://staff.example.com",
                        "--firefox-profile",
                        "example.com",
                        "--basic-file",
                        str(basic_path),
                    ]
                )
            self.assertEqual(rc, 0)
            mock_ensure.assert_called_once()
            self.assertEqual(mock_ensure.call_args.kwargs.get("firefox_profile"), "example.com")
            payload = json.loads(stdout.getvalue())
            self.assertEqual(
                payload,
                {
                    "Cookie": "IDCSessionToken=xyz",
                    "Authorization": f"Basic {encoded}",
                },
            )

    def test_exec_injects_and_unsets_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            captured = {}

            def fake_execvp(file: str, argv: list[str]) -> None:
                captured["file"] = file
                captured["argv"] = argv
                captured["cookie_env"] = os.environ.get("GRAFANA_EXTRA_HEADERS")
                captured["token_present"] = "GRAFANA_SERVICE_ACCOUNT_TOKEN" in os.environ

            with mock.patch.dict(os.environ, {"GRAFANA_SERVICE_ACCOUNT_TOKEN": "stale"}, clear=False), mock.patch.object(
                ava_mcp, "ensure_session", return_value="IDCSessionToken=exec123"
            ) as mock_ensure, mock.patch.object(os, "execvp", side_effect=fake_execvp):
                ava_mcp.main(
                    [
                        "--state-dir",
                        tmp,
                        "exec",
                        "--perimeter",
                        "https://staff.example.com",
                        "--firefox-profile",
                        "example.com",
                        "--cookie-env",
                        "GRAFANA_EXTRA_HEADERS",
                        "--cookie-format",
                        "json-header",
                        "--unset-env",
                        "GRAFANA_SERVICE_ACCOUNT_TOKEN",
                        "--",
                        "uvx",
                        "mcp-grafana@2.2.0",
                    ]
                )
            mock_ensure.assert_called_once()
            self.assertEqual(mock_ensure.call_args.kwargs.get("firefox_profile"), "example.com")
            self.assertEqual(captured["file"], "uvx")
            self.assertEqual(captured["argv"], ["uvx", "mcp-grafana@2.2.0"])
            self.assertEqual(json.loads(captured["cookie_env"]), {"Cookie": "IDCSessionToken=exec123"})
            self.assertFalse(captured["token_present"])

    def test_exec_watch_cookie_terminates_child_on_cookie_rotation_and_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cookie_file = Path(tmp) / "session-cookie"
            ava_mcp.write_private(cookie_file, "IDCSessionToken=initial")

            class FakeProc:
                def __init__(self, on_wait):
                    self._on_wait = on_wait
                    self.returncode = None
                    self.terminated = False

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    if self.returncode is not None:
                        return self.returncode
                    self._on_wait()
                    raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)

                def terminate(self):
                    self.terminated = True
                    self.returncode = 0

                def kill(self):
                    self.returncode = -9

            def rotate_cookie():
                ava_mcp.write_private(cookie_file, "IDCSessionToken=rotated")

            proc_rot = FakeProc(rotate_cookie)
            with mock.patch.object(ava_mcp.subprocess, "Popen", return_value=proc_rot):
                rc_rot = ava_mcp._run_watched_child(
                    ["mcp-grafana"],
                    cookie_file,
                    "IDCSessionToken=initial",
                    "https://staff.example.com/ops/grafana/api/health",
                    poll_interval=0.01,
                    probe_interval=60.0,
                )
            self.assertEqual(rc_rot, 0)
            self.assertTrue(proc_rot.terminated)

            ava_mcp.write_private(cookie_file, "IDCSessionToken=expiring")
            proc_exp = FakeProc(lambda: None)
            mono_vals = iter([0.0, 61.0])
            with mock.patch.object(ava_mcp.subprocess, "Popen", return_value=proc_exp), mock.patch.object(
                ava_mcp.time, "monotonic", side_effect=lambda: next(mono_vals)
            ), mock.patch.object(ava_mcp, "session_status", return_value=303):
                rc_exp = ava_mcp._run_watched_child(
                    ["mcp-grafana"],
                    cookie_file,
                    "IDCSessionToken=expiring",
                    "https://staff.example.com/ops/grafana/api/health",
                    poll_interval=0.01,
                    probe_interval=60.0,
                )
            self.assertEqual(rc_exp, 1)
            self.assertTrue(proc_exp.terminated)


if __name__ == "__main__":
    unittest.main()
