"""Pure-stdlib Chrome DevTools Protocol (CDP) real-browser E2E harness + scripted server fixture.

Zero third-party dependencies. Discovers Chrome/Chromium generically (zero hardcoded personal paths),
launches isolated headless instances with `--remote-debugging-port=0`, captures console errors,
uncaught page exceptions, and HTTP >= 400 responses, and drives real visible DOM clicks/typing via
CDP Input events (checking visibility, enabled state, bounding box, and elementFromPoint hit-testing).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import pytest

from stratum.engine import (
    LLMCallResponse,
    TokenUsage,
    extract_text_from_content,
    make_model_output_step,
)
from stratum.server import HarnessHTTPServer, HarnessServerState, create_server

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_DEVTOOLS_URL_RE = re.compile(r"DevTools listening on (ws://127\.0\.0\.1:\d+/[^\s]+)")


def find_chrome_binary() -> Path | None:
    """Discover a local headless-capable Chrome or Chromium binary generically."""
    candidates: list[Path] = []
    env_bin = (os.environ.get("CHROME_BIN") or "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    home = Path.home()
    for base in (home / "Library" / "Caches" / "ms-playwright", home / ".cache" / "ms-playwright"):
        if base.is_dir():
            candidates.extend(sorted(base.glob("chromium_headless_shell-*/**/chrome-headless-shell"), reverse=True))
            candidates.extend(sorted(base.glob("chromium-*/**/chrome"), reverse=True))
            candidates.extend(sorted(base.glob("chromium-*/**/Google Chrome for Testing"), reverse=True))
    for fixed in (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ):
        candidates.append(Path(fixed))
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        hit = shutil.which(name)
        if hit:
            candidates.append(Path(hit))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def require_chrome() -> Path:
    """Return local Chrome/Chromium executable or gracefully skip when unavailable (e.g. minimal CI)."""
    binary = find_chrome_binary()
    if binary is None:
        pytest.skip("No Chrome/Chromium binary installed; skipping real-browser E2E workflow test.")
    return binary


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("CDP WebSocket closed unexpectedly.")
        buf.extend(chunk)
    return bytes(buf)


class _CDPWebSocket:
    """Minimal pure-stdlib RFC 6455 WebSocket client for loopback Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, *, on_event: Callable[[str, dict[str, Any]], None] | None = None) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self._sock = socket.create_connection((host, port), timeout=15.0)
        self._sock.settimeout(None)
        self._send_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, tuple[threading.Event, list[dict[str, Any]]]] = {}
        self._next_id = 0
        self._closed = False
        self._on_event = on_event
        self._handshake(host, port, path)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _handshake(self, host: str, port: int, path: str) -> None:
        raw_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected = base64.b64encode(hashlib.sha1((raw_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {raw_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self._sock.sendall(req)
        raw_hdr = bytearray()
        while b"\r\n\r\n" not in raw_hdr:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP handshake failed before headers completed.")
            raw_hdr.extend(chunk)
        head_text = raw_hdr.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        if "101" not in head_text.splitlines()[0]:
            raise ConnectionError(f"CDP WebSocket handshake rejected: {head_text[:200]}")
        if expected not in head_text:
            raise ConnectionError("CDP WebSocket Sec-WebSocket-Accept mismatch.")

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        with self._send_lock:
            if not self._closed:
                self._sock.sendall(bytes(header) + masked)

    def _read_message(self) -> tuple[int, bytes]:
        chunks: list[bytes] = []
        msg_opcode = 0
        while True:
            b1, b2 = _recv_exact(self._sock, 2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", _recv_exact(self._sock, 2))[0]
            elif length == 127:
                length = struct.unpack("!Q", _recv_exact(self._sock, 8))[0]
            mask_key = _recv_exact(self._sock, 4) if masked else b""
            data = _recv_exact(self._sock, length) if length else b""
            if masked:
                data = bytes(b ^ mask_key[i & 3] for i, b in enumerate(data))
            if opcode == 0x9:  # Ping
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                return 0x8, data
            if opcode != 0x0:
                msg_opcode = opcode
            chunks.append(data)
            if fin:
                return msg_opcode, b"".join(chunks)

    def _read_loop(self) -> None:
        while not self._closed:
            try:
                opcode, payload = self._read_message()
            except OSError:
                break
            if opcode == 0x8:
                break
            if opcode != 0x1:
                continue
            try:
                msg = json.loads(payload.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if "id" in msg:
                cmd_id = int(msg["id"])
                with self._pending_lock:
                    slot = self._pending.pop(cmd_id, None)
                if slot is not None:
                    slot[1].append(msg)
                    slot[0].set()
            elif "method" in msg and self._on_event is not None:
                self._on_event(str(msg["method"]), dict(msg.get("params") or {}))
        self._closed = True
        with self._pending_lock:
            for ev, _holder in self._pending.values():
                ev.set()
            self._pending.clear()

    def send(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float = 15.0) -> dict[str, Any]:
        with self._pending_lock:
            self._next_id += 1
            cmd_id = self._next_id
            ev = threading.Event()
            holder: list[dict[str, Any]] = []
            self._pending[cmd_id] = (ev, holder)
        payload = json.dumps({"id": cmd_id, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, payload)
        if not ev.wait(timeout=timeout_s):
            with self._pending_lock:
                self._pending.pop(cmd_id, None)
            raise TimeoutError(f"CDP command timed out after {timeout_s}s: {method}")
        if not holder:
            raise ConnectionError(f"CDP connection closed while waiting for {method}")
        resp = holder[0]
        if "error" in resp:
            raise RuntimeError(f"CDP {method} failed: {resp['error']}")
        return dict(resp.get("result") or {})

    def close(self) -> None:
        self._closed = True
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


class BrowserPage:
    """High-level real-browser driver with continuous console, exception, and HTTP error capture."""

    def __init__(self, ws_url: str, *, viewport: tuple[int, int] = (1440, 960)) -> None:
        self._lock = threading.Lock()
        self.console_errors: list[str] = []
        self.console_warnings: list[str] = []
        self.page_exceptions: list[str] = []
        self.http_errors: list[dict[str, Any]] = []
        self.dialogs: list[dict[str, Any]] = []
        self._request_urls: dict[str, str] = {}
        self._load_event = threading.Event()
        self._ws = _CDPWebSocket(ws_url, on_event=self._handle_cdp_event)
        self._ws.send("Page.enable")
        self._ws.send("Runtime.enable")
        self._ws.send("Network.enable")
        self._ws.send("DOM.enable")
        self._ws.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": viewport[0], "height": viewport[1], "deviceScaleFactor": 1, "mobile": False},
        )

    def _handle_cdp_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Page.loadEventFired":
            self._load_event.set()
            return
        if method == "Runtime.consoleAPICalled":
            ctype = str(params.get("type") or "")
            args = params.get("args") or []
            parts = [str(a.get("value", a.get("description", a.get("type", "")))) for a in args if isinstance(a, dict)]
            msg = " ".join(parts).strip()
            with self._lock:
                if ctype in ("error", "assert"):
                    self.console_errors.append(msg)
                elif ctype == "warning":
                    self.console_warnings.append(msg)
        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails") or {}
            exc = details.get("exception") or {}
            desc = str(exc.get("description") or details.get("text") or "Uncaught exception")
            with self._lock:
                self.page_exceptions.append(desc)
        elif method == "Network.requestWillBeSent":
            req_id = str(params.get("requestId") or "")
            req_obj = params.get("request") or {}
            url = str(req_obj.get("url") or "")
            if req_id and url:
                with self._lock:
                    self._request_urls[req_id] = url
        elif method == "Network.loadingFinished":
            req_id = str(params.get("requestId") or "")
            if req_id:
                with self._lock:
                    self._request_urls.pop(req_id, None)
        elif method == "Network.responseReceived":
            resp = params.get("response") or {}
            status = int(resp.get("status") or 0)
            url = str(resp.get("url") or "")
            if status >= 400 and not any(ext in url for ext in ("fonts.googleapis.com", "fonts.gstatic.com")):
                with self._lock:
                    self.http_errors.append({"status": status, "url": url, "statusText": str(resp.get("statusText") or "")})
        elif method == "Network.loadingFailed":
            req_id = str(params.get("requestId") or "")
            err_text = str(params.get("errorText") or "")
            with self._lock:
                url = self._request_urls.pop(req_id, "")
            is_local = ("127.0.0.1" in url) or ("localhost" in url)
            is_ext_font = any(ext in url for ext in ("fonts.googleapis.com", "fonts.gstatic.com"))
            if err_text and err_text != "net::ERR_ABORTED" and is_local and not is_ext_font:
                with self._lock:
                    self.http_errors.append({"status": 0, "url": url, "statusText": err_text})
        elif method == "Page.javascriptDialogOpening":
            with self._lock:
                self.dialogs.append({"type": str(params.get("type") or ""), "message": str(params.get("message") or "")})
            try:
                self._ws.send("Page.handleJavaScriptDialog", {"accept": True}, timeout_s=3.0)
            except Exception:
                pass

    def close(self) -> None:
        self._ws.close()

    def clear_errors(self) -> None:
        with self._lock:
            self.console_errors.clear()
            self.page_exceptions.clear()
            self.http_errors.clear()
            self.dialogs.clear()

    def assert_clean(self, *, allowed_http_errors: tuple[tuple[str, int], ...] = ()) -> None:
        with self._lock:
            c_errs = list(self.console_errors)
            p_excs = list(self.page_exceptions)
            h_errs = [
                h for h in self.http_errors
                if not any(sub in h["url"] and h["status"] == code for sub, code in allowed_http_errors)
            ]
        assert not c_errs, f"Browser console errors detected: {c_errs}"
        assert not p_excs, f"Uncaught browser page exceptions detected: {p_excs}"
        assert not h_errs, f"Unexpected HTTP >= 400 responses detected: {h_errs}"

    def eval_js(self, expression: str, *, await_promise: bool = True, timeout_s: float = 15.0) -> Any:
        res = self._ws.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": await_promise},
            timeout_s=timeout_s,
        )
        if "exceptionDetails" in res:
            details = res["exceptionDetails"]
            exc = details.get("exception") or {}
            raise RuntimeError(f"JS evaluation error: {exc.get('description') or details.get('text')}")
        return (res.get("result") or {}).get("value")

    def goto(self, url: str, *, wait_selector: str = "#prompt-input", timeout_s: float = 15.0) -> None:
        self._load_event.clear()
        self._ws.send("Page.navigate", {"url": url}, timeout_s=timeout_s)
        self._load_event.wait(timeout=timeout_s)
        self.wait_for('document.readyState === "complete"', timeout_s=timeout_s, desc=f"load {url}")
        if wait_selector:
            self.wait_for_selector(wait_selector, visible=False, timeout_s=timeout_s)
        self.wait_for(
            '(() => { const el = document.querySelector("#workspace-pill-label"); return el && (el.textContent || "").trim().length > 0; })()',
            timeout_s=timeout_s,
            desc="initial /api/state hydration",
        )

    def reload(self, *, wait_selector: str = "#prompt-input", timeout_s: float = 15.0) -> None:
        self._load_event.clear()
        self._ws.send("Page.reload", {"ignoreCache": True}, timeout_s=timeout_s)
        self._load_event.wait(timeout=timeout_s)
        self.wait_for('document.readyState === "complete"', timeout_s=timeout_s, desc="page reload")
        if wait_selector:
            self.wait_for_selector(wait_selector, visible=False, timeout_s=timeout_s)
        self.wait_for(
            '(() => { const el = document.querySelector("#workspace-pill-label"); return el && (el.textContent || "").trim().length > 0; })()',
            timeout_s=timeout_s,
            desc="post-reload /api/state hydration",
        )

    def open_inspect_tab(self, tab_name: str, *, timeout_s: float = 10.0) -> None:
        """Ensure Right Folio inspector is open and switch to `memory`, `tools`, or `preferences` tab."""
        tab_sel = f'[data-folio-tab="{tab_name}"]'
        if not self.is_visible(tab_sel):
            self.click("#btn-inspect", timeout_s=timeout_s)
            self.wait_for_selector(tab_sel, visible=True, timeout_s=timeout_s)
        self.click(tab_sel, timeout_s=timeout_s)

    def send_chat(self, message: str, *, timeout_s: float = 10.0) -> None:
        """Type into `#prompt-input` and click `#btn-send` as a real user."""
        self.type_text("#prompt-input", message, clear=True, timeout_s=timeout_s)
        self.click("#btn-send", timeout_s=timeout_s)

    def wait_for(self, predicate_js: str, *, timeout_s: float = 10.0, desc: str = "") -> Any:
        deadline = time.monotonic() + timeout_s
        last_err = ""
        while time.monotonic() < deadline:
            try:
                val = self.eval_js(f"Boolean({predicate_js})")
                if val:
                    return val
            except RuntimeError as exc:
                last_err = str(exc)
            time.sleep(0.05)
        with self._lock:
            diag = {
                "console_errors": self.console_errors[-5:],
                "page_exceptions": self.page_exceptions[-5:],
                "http_errors": self.http_errors[-5:],
            }
        raise TimeoutError(
            f"Timed out after {timeout_s}s waiting for {desc or predicate_js!r}. last_err={last_err!r} diag={diag}"
        )

    def is_visible(self, selector: str) -> bool:
        sel_j = json.dumps(selector)
        return bool(self.eval_js(f"""(() => {{
            const el = document.querySelector({sel_j});
            if (!el) return false;
            if (el.hidden) return false;
            let cur = el;
            while (cur && cur.nodeType === 1) {{
                const st = window.getComputedStyle(cur);
                if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") === 0) return false;
                cur = cur.parentElement;
            }}
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        }})()"""))

    def wait_for_selector(self, selector: str, *, visible: bool = True, timeout_s: float = 10.0) -> None:
        sel_j = json.dumps(selector)
        if not visible:
            self.wait_for(f"document.querySelector({sel_j}) !== null", timeout_s=timeout_s, desc=f"selector {selector}")
            return
        self.wait_for(f"""(() => {{
            const el = document.querySelector({sel_j});
            if (!el || el.hidden) return false;
            let cur = el;
            while (cur && cur.nodeType === 1) {{
                const st = window.getComputedStyle(cur);
                if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") === 0) return false;
                cur = cur.parentElement;
            }}
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        }})()""", timeout_s=timeout_s, desc=f"visible {selector}")

    def wait_for_hidden(self, selector: str, *, timeout_s: float = 10.0) -> None:
        sel_j = json.dumps(selector)
        self.wait_for(f"""(() => {{
            const el = document.querySelector({sel_j});
            if (!el || el.hidden) return true;
            let cur = el;
            while (cur && cur.nodeType === 1) {{
                const st = window.getComputedStyle(cur);
                if (st.display === "none" || st.visibility === "hidden") return true;
                cur = cur.parentElement;
            }}
            const r = el.getBoundingClientRect();
            return r.width === 0 || r.height === 0;
        }})()""", timeout_s=timeout_s, desc=f"hidden {selector}")

    def wait_for_text(self, selector: str, substring: str, *, timeout_s: float = 10.0) -> str:
        sel_j = json.dumps(selector)
        sub_j = json.dumps(substring)
        self.wait_for(
            f"(() => {{ const el = document.querySelector({sel_j}); return el && (el.innerText || el.textContent || '').includes({sub_j}); }})()",
            timeout_s=timeout_s,
            desc=f"{selector} containing {substring!r}",
        )
        return self.text_content(selector)

    def text_content(self, selector: str) -> str:
        sel_j = json.dumps(selector)
        return str(self.eval_js(f"(() => {{ const el = document.querySelector({sel_j}); return el ? (el.innerText || el.textContent || '') : ''; }})()") or "")

    def count(self, selector: str) -> int:
        sel_j = json.dumps(selector)
        return int(self.eval_js(f"document.querySelectorAll({sel_j}).length") or 0)

    def get_attribute(self, selector: str, attr: str) -> str | None:
        sel_j = json.dumps(selector)
        attr_j = json.dumps(attr)
        val = self.eval_js(f"(() => {{ const el = document.querySelector({sel_j}); return el ? el.getAttribute({attr_j}) : null; }})()")
        return None if val is None else str(val)

    def click(self, selector: str, *, timeout_s: float = 10.0, check_hit: bool = True) -> None:
        """Click a real visible, enabled element at its center via CDP Input.dispatchMouseEvent."""
        self.wait_for_selector(selector, visible=True, timeout_s=timeout_s)
        sel_j = json.dumps(selector)
        info = self.eval_js(f"""(() => {{
            const el = document.querySelector({sel_j});
            if (!el) return {{ok: false, reason: "missing"}};
            if (el.disabled) return {{ok: false, reason: "disabled"}};
            el.scrollIntoView({{block: "center", inline: "center"}});
            const r = el.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            const inViewport = cx >= 0 && cy >= 0 && cx <= window.innerWidth && cy <= window.innerHeight;
            const hit = inViewport ? document.elementFromPoint(cx, cy) : null;
            const hitOk = Boolean(hit) && inViewport && (hit === el || el.contains(hit) || (hit.closest && hit.closest({sel_j}) === el));
            return {{
                ok: r.width > 0 && r.height > 0,
                cx, cy, hitOk,
                hitDesc: hit ? (hit.tagName + (hit.id ? "#" + hit.id : "") + (hit.className ? "." + String(hit.className).trim().replace(/\\s+/g, ".") : "")) : "none"
            }};
        }})()""")
        if not info or not info.get("ok"):
            raise AssertionError(f"Element {selector!r} is not clickable: {info}")
        if check_hit and not info.get("hitOk"):
            raise AssertionError(
                f"Element {selector!r} is obscured at ({info['cx']:.1f}, {info['cy']:.1f}) by {info.get('hitDesc')!r}"
            )
        cx, cy = float(info["cx"]), float(info["cy"])
        self._ws.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": cx, "y": cy})
        self._ws.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1})
        self._ws.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1})

    def type_text(self, selector: str, text: str, *, clear: bool = True, timeout_s: float = 10.0) -> None:
        """Focus a real visible input/textarea and enter text via CDP Input.insertText."""
        self.click(selector, timeout_s=timeout_s)
        sel_j = json.dumps(selector)
        if clear:
            self.eval_js(f"""(() => {{
                const el = document.querySelector({sel_j});
                el.focus();
                el.value = "";
                el.dispatchEvent(new Event("input", {{bubbles: true}}));
            }})()""")
        if text:
            self._ws.send("Input.insertText", {"text": text})
            self.eval_js(f"""(() => {{
                const el = document.querySelector({sel_j});
                if (el) el.dispatchEvent(new Event("change", {{bubbles: true}}));
            }})()""")

    def select_option(self, selector: str, value: str, *, timeout_s: float = 10.0) -> None:
        self.wait_for_selector(selector, visible=True, timeout_s=timeout_s)
        sel_j = json.dumps(selector)
        val_j = json.dumps(value)
        ok = self.eval_js(f"""(() => {{
            const el = document.querySelector({sel_j});
            if (!el || el.disabled) return false;
            const opts = Array.from(el.options || []).map(o => o.value);
            if (!opts.includes({val_j})) return false;
            el.value = {val_j};
            el.dispatchEvent(new Event("input", {{bubbles: true}}));
            el.dispatchEvent(new Event("change", {{bubbles: true}}));
            return true;
        }})()""")
        assert ok, f"Could not select value {value!r} on {selector!r}"

    def press_key(self, key: str, *, modifiers: int = 0) -> None:
        """Send a real CDP keyboard event (modifiers: 1=Alt, 2=Ctrl, 4=Meta, 8=Shift)."""
        key_map = {
            "Enter": ("Enter", "Enter", 13),
            "Escape": ("Escape", "Escape", 27),
            "Tab": ("Tab", "Tab", 9),
            "Backspace": ("Backspace", "Backspace", 8),
        }
        if key in key_map:
            k_name, code, vk = key_map[key]
        elif len(key) == 1:
            k_name = key
            code = f"Key{key.upper()}" if key.isalpha() else f"Digit{key}"
            vk = ord(key.upper())
        else:
            k_name, code, vk = key, key, 0
        base = {"key": k_name, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk, "modifiers": modifiers}
        self._ws.send("Input.dispatchKeyEvent", {"type": "rawKeyDown", **base})
        if len(key) == 1 and modifiers == 0:
            self._ws.send("Input.dispatchKeyEvent", {"type": "char", "text": key, **base})
        self._ws.send("Input.dispatchKeyEvent", {"type": "keyUp", **base})


class HeadlessBrowser:
    """Context manager launching an isolated headless Chrome/Chromium instance with automatic cleanup."""

    def __init__(self, *, viewport: tuple[int, int] = (1440, 960)) -> None:
        self._viewport = viewport
        self._proc: subprocess.Popen[str] | None = None
        self._user_data_dir: Path | None = None
        self._page: BrowserPage | None = None

    def __enter__(self) -> BrowserPage:
        binary = require_chrome()
        self._user_data_dir = Path(tempfile.mkdtemp(prefix="sh_e2e_chrome_"))
        cmd = [str(binary)]
        if "headless-shell" not in binary.name.lower():
            cmd.append("--headless=new")
        cmd.extend([
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            f"--window-size={self._viewport[0]},{self._viewport[1]}",
            f"--user-data-dir={self._user_data_dir}",
            "about:blank",
        ])
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            debug_port = self._wait_for_devtools_port(timeout_s=15.0)
            ws_url = self._get_page_ws_url(debug_port)
            self._page = BrowserPage(ws_url, viewport=self._viewport)
            return self._page
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _wait_for_devtools_port(self, *, timeout_s: float) -> int:
        assert self._proc is not None and self._proc.stderr is not None
        stderr_lines: list[str] = []
        found_port: list[int] = []
        done = threading.Event()

        def _drain() -> None:
            assert self._proc is not None and self._proc.stderr is not None
            for line in self._proc.stderr:
                stderr_lines.append(line.rstrip())
                m = _DEVTOOLS_URL_RE.search(line)
                if m and not found_port:
                    parsed = urllib.parse.urlsplit(m.group(1))
                    if parsed.port:
                        found_port.append(int(parsed.port))
                        done.set()
            done.set()

        threading.Thread(target=_drain, daemon=True).start()
        if not done.wait(timeout=timeout_s) or not found_port:
            raise RuntimeError(f"Headless Chrome failed to open DevTools port within {timeout_s}s: {stderr_lines[-10:]}")
        return found_port[0]

    @staticmethod
    def _get_page_ws_url(port: int) -> str:
        for _ in range(30):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/json/list")
                resp = conn.getresponse()
                targets = json.loads(resp.read().decode("utf-8"))
                conn.close()
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        return str(t["webSocketDebuggerUrl"])
                conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn2.request("PUT", "/json/new?about:blank")
                resp2 = conn2.getresponse()
                created = json.loads(resp2.read().decode("utf-8"))
                conn2.close()
                if created.get("webSocketDebuggerUrl"):
                    return str(created["webSocketDebuggerUrl"])
            except (OSError, json.JSONDecodeError):
                time.sleep(0.1)
        raise RuntimeError(f"Unable to discover page target on DevTools port {port}")

    def __exit__(self, *_exc: Any) -> None:
        if self._page is not None:
            try:
                self._page.close()
            except Exception:
                pass
            self._page = None
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=3)
                except OSError:
                    pass
            self._proc = None
        if self._user_data_dir is not None:
            shutil.rmtree(self._user_data_dir, ignore_errors=True)
            self._user_data_dir = None


@dataclass
class ScriptedTurn:
    """One deterministic backend response (supports streaming chunks, thoughts, tool calls, and gates)."""

    reply: str = "Done."
    thought: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    stream_chunks: list[str] = field(default_factory=list)
    chunk_delay_s: float = 0.0
    wait_event: threading.Event | None = None
    on_start: Callable[[dict[str, Any]], None] | None = None
    input_tokens: int = 1200
    cached_tokens: int = 800
    output_tokens: int = 120


class ScriptedE2EBackend:
    """Zero-spend scripted `InteractionsBackend` for deterministic real-browser E2E workflows."""

    def __init__(self, handler: Callable[[dict[str, Any]], ScriptedTurn] | None = None) -> None:
        self._handler = handler
        self._queue: list[ScriptedTurn] = []
        self._lock = threading.Lock()
        self.calls: list[dict[str, Any]] = []

    def enqueue(self, *turns: ScriptedTurn) -> None:
        with self._lock:
            self._queue.extend(turns)

    def create_interaction(
        self,
        *,
        model: str,
        system_instruction: str,
        tools: list[dict[str, Any]],
        input_steps: list[dict[str, Any]],
        thinking_level: str = "medium",
        stream: bool = False,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> LLMCallResponse:
        last_user = ""
        last_tool_result = ""
        tool_results: list[dict[str, Any]] = []
        for st in reversed(input_steps):
            stype = st.get("type")
            if stype == "function_result":
                txt = extract_text_from_content(st.get("result"))
                if not last_tool_result:
                    last_tool_result = txt
                tool_results.append({
                    "name": str(st.get("name") or ""),
                    "text": txt,
                    "is_error": bool(st.get("is_error", False)),
                })
            elif not last_user and stype in ("user_input", "user"):
                last_user = extract_text_from_content(st.get("content"))
                break
        tool_results.reverse()
        call_info = {
            "model": model,
            "system_instruction": system_instruction,
            "tools": [t.get("name") for t in tools],
            "input_steps": input_steps,
            "last_user": last_user,
            "user_prompt": last_user.rsplit("\n\n---\n\n", 1)[-1].strip(),
            "last_tool_result": last_tool_result,
            "tool_results": tool_results,
            "thinking_level": thinking_level,
            "stream": stream,
        }
        with self._lock:
            self.calls.append(call_info)
            turn = self._queue.pop(0) if self._queue else None
        if turn is None and self._handler is not None:
            turn = self._handler(call_info)
        if turn is None:
            turn = ScriptedTurn(reply=f"Acknowledged: {last_user[:80]}")

        if turn.on_start is not None:
            turn.on_start(call_info)
        if turn.wait_event is not None:
            turn.wait_event.wait(timeout=15.0)

        steps: list[dict[str, Any]] = []
        if turn.thought:
            if on_event is not None:
                on_event({"type": "thought_delta", "text": turn.thought, "index": 0})
            steps.append({"type": "thought", "summary": [{"type": "text", "text": turn.thought}]})

        if turn.tool_calls:
            for idx, tc in enumerate(turn.tool_calls, start=1):
                steps.append({
                    "type": "function_call",
                    "id": str(tc.get("id") or f"fc_{len(self.calls)}_{idx}"),
                    "name": str(tc["name"]),
                    "arguments": dict(tc.get("arguments") or {}),
                })
        else:
            chunks = turn.stream_chunks or ([turn.reply] if turn.reply else [])
            assembled: list[str] = []
            for ch in chunks:
                if turn.chunk_delay_s > 0:
                    time.sleep(turn.chunk_delay_s)
                if on_event is not None:
                    on_event({"type": "text_delta", "text": ch, "index": 1})
                assembled.append(ch)
            steps.append(make_model_output_step("".join(assembled)))

        return LLMCallResponse(
            steps=steps,
            usage=TokenUsage(
                total_input_tokens=turn.input_tokens,
                total_cached_tokens=turn.cached_tokens,
                total_output_tokens=turn.output_tokens,
                total_tokens=turn.input_tokens + turn.output_tokens,
            ),
            wall_ms=5.0,
            ttft_ms=2.0,
            status="completed",
        )


class E2EHarnessServer:
    """Context manager running a real localhost `HarnessHTTPServer` against isolated `tmp_path`."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        workspace_root: Path | None = None,
        backend: ScriptedE2EBackend | None = None,
        use_backend: bool = True,
        pre_onboarded: bool = True,
        enable_tools_in_chat: bool = True,
    ) -> None:
        self.tmp_path = tmp_path
        self.workspace_root = workspace_root or (tmp_path / "workspace")
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.state_dir = tmp_path / "state"
        self.config_dir = tmp_path / "config"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_path = self.state_dir / "budget_ledger.json"
        self.backend = backend if backend is not None else (ScriptedE2EBackend() if use_backend else None)
        self.use_backend = use_backend
        self.pre_onboarded = pre_onboarded
        self.enable_tools_in_chat = enable_tools_in_chat
        self.runtime: HarnessServerState | None = None
        self.server: HarnessHTTPServer | None = None
        self.port: int = 0
        self.url: str = ""

    def __enter__(self) -> "E2EHarnessServer":
        if self.pre_onboarded:
            (self.config_dir / "onboarding.json").write_text(
                json.dumps({"completed": True, "provider": "gemini", "global_cap_usd": 20.0}) + "\n",
                encoding="utf-8",
            )
        b_factory = (lambda: self.backend) if (self.use_backend and self.backend is not None) else None
        self.runtime = HarnessServerState(
            workspace_root=self.workspace_root,
            state_dir=self.state_dir,
            config_dir=self.config_dir,
            ledger_path=self.ledger_path,
            backend_factory=b_factory,
            enable_tools_in_chat=self.enable_tools_in_chat,
        )
        self.server = create_server(host="127.0.0.1", port=0, runtime=self.runtime)
        self.port = int(self.server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.server is not None:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass
            self.server = None
        if self.runtime is not None:
            try:
                self.runtime.close_all_mcp()
            except Exception:
                pass
            self.runtime = None
