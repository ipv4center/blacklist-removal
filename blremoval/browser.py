"""Chrome driver: CDP client + proxied browser lifecycle.

Why a real browser? Many delist forms use reCAPTCHA v2 (checkbox). The token
cannot be produced externally; Google checks the consistency of the browser
that minted the token and the IP it comes from. So the form must be filled and
submitted in a real Chrome, through the target IP's proxy.

CDP is raw but dependency-free: the only external package is
`websocket-client`.
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

import websocket

from .net import Bridge

CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
]


def find_chrome(explicit: str | None = None) -> str:
    """Finds the Chrome executable.

    The `BLREMOVAL_CHROME` environment variable overrides everything.
    """
    for cand in (explicit, os.environ.get("BLREMOVAL_CHROME")):
        if cand and os.path.exists(cand):
            return cand
    for cand in CHROME_CANDIDATES:
        if os.path.exists(cand):
            return cand
    raise FileNotFoundError(
        "Chrome not found. Install it or point BLREMOVAL_CHROME to its path.")


class CDP:
    """Minimal Chrome DevTools Protocol client (single tab)."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.ws = None
        self._id = 0

    def connect(self, url_match: str | None = None) -> dict:
        targets = json.load(urllib.request.urlopen(
            f"http://127.0.0.1:{self.port}/json", timeout=5))
        pages = [t for t in targets if t.get("type") == "page"]
        if url_match:
            pages = [p for p in pages if url_match in (p.get("url") or "")] or pages
        if not pages:
            raise RuntimeError("CDP page target not found")
        self.ws = websocket.create_connection(
            pages[0]["webSocketDebuggerUrl"], timeout=30, suppress_origin=True)
        return pages[0]

    def cmd(self, method: str, params: dict | None = None,
            timeout: float = 30) -> dict:
        self._id += 1
        mid = self._id
        self.ws.send(json.dumps({"id": mid, "method": method,
                                 "params": params or {}}))
        end = time.time() + timeout
        while time.time() < end:
            self.ws.settimeout(max(0.5, end - time.time()))
            try:
                msg = json.loads(self.ws.recv())
            except Exception:
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(msg["error"].get("message", "cdp error"))
                return msg.get("result", {})
        raise TimeoutError(method)

    def close(self) -> None:
        if self.ws:
            try:
                self.ws.close()
            except Exception:
                pass

    # -------------------------------------------------- helpers
    def evaljs(self, expression: str, await_promise: bool = False,
               timeout: float = 30):
        r = self.cmd("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
        }, timeout=timeout)
        exc = r.get("exceptionDetails")
        if exc:
            raise RuntimeError("js: " + json.dumps(exc)[:300])
        return r.get("result", {}).get("value")

    def body_text(self) -> str:
        """Page text; doesn't blow up while the page is still empty."""
        return self.evaljs("document.body ? document.body.innerText : ''") or ""

    def goto(self, url: str, settle: float = 2.0) -> None:
        self.cmd("Page.enable")
        self.cmd("Page.navigate", {"url": url})
        time.sleep(settle)
        for _ in range(20):
            if self.evaljs("document.readyState") in ("interactive", "complete"):
                break
            time.sleep(0.4)
        time.sleep(0.6)

    def bring_to_front(self) -> None:
        """Un-minimizes the window (CDP) and focuses the tab.

        This is the reliable half of "show the window": it works through the
        automation Chrome's own debug port, so it can never grab the user's
        personal Chrome. macOS frontmost is handled by Chrome.raise_window.
        """
        try:
            wid = self.cmd("Browser.getWindowForTarget").get("windowId")
            if wid is not None:
                self.cmd("Browser.setWindowBounds", {
                    "windowId": wid,
                    "bounds": {"windowState": "normal"}})
        except Exception:
            pass
        try:
            self.cmd("Page.bringToFront")
        except Exception:
            pass

    def mouse_move(self, x: int, y: int) -> None:
        self.cmd("Input.dispatchMouseEvent", {
            "type": "mouseMoved", "x": x, "y": y, "buttons": 0})

    def click(self, x: int, y: int) -> None:
        for mtype in ("mousePressed", "mouseReleased"):
            self.cmd("Input.dispatchMouseEvent", {
                "type": mtype, "x": x, "y": y, "button": "left",
                "clickCount": 1,
                "buttons": 1 if mtype == "mousePressed" else 0})

    def human_click(self, x: int, y: int) -> None:
        """Bezier-curve approach + click, to avoid tripping the reCAPTCHA score.

        A straight 3-point jump looks like a bot to Google's risk model. The
        pointer is moved along a random cubic Bezier with per-step jitter and
        an ease-in/out timing curve, then a short dwell before the click.
        """
        x0, y0 = x - random.randint(35, 60), y - random.randint(25, 45)
        # two random control points -> the curve bends differently every time
        c1x, c1y = x0 + random.randint(-25, 25), y0 + random.randint(-15, 25)
        c2x, c2y = x + random.randint(-25, 25), y - random.randint(5, 30)
        steps = random.randint(14, 22)
        for i in range(1, steps + 1):
            t = i / steps
            e = t * t * (3 - 2 * t)               # smoothstep: slow-fast-slow
            mt = 1 - e
            bx = (mt ** 3 * x0 + 3 * mt ** 2 * e * c1x
                  + 3 * mt * e ** 2 * c2x + e ** 3 * x)
            by = (mt ** 3 * y0 + 3 * mt ** 2 * e * c1y
                  + 3 * mt * e ** 2 * c2y + e ** 3 * y)
            self.mouse_move(int(bx) + random.randint(-1, 1),
                            int(by) + random.randint(-1, 1))
            time.sleep(random.uniform(0.012, 0.045))
        time.sleep(random.uniform(0.10, 0.30))    # dwell on the target
        self.click(x + random.randint(-1, 1), y + random.randint(-1, 1))
        time.sleep(random.uniform(0.06, 0.12))

    def click_link(self, css_selector: str) -> bool:
        """Finds the first link with the given CSS selector and really clicks it.

        CRITICAL: going to the form URL with `Page.navigate` does NOT carry a
        `Referer` header. Many forms (DroneBL included) check the referer and
        reject you. Clicking the real link makes the browser send a natural
        referer — lose this and you can't open the form at all.
        """
        pos = self.evaljs(
            "(function(){var a=document.querySelector(%s);"
            "if(!a) return '';"
            "a.scrollIntoView({block:'center'});"
            "var r=a.getBoundingClientRect();"
            "return JSON.stringify({x:Math.round(r.left+r.width/2),"
            "y:Math.round(r.top+r.height/2)});})()"
            % json.dumps(css_selector))
        if not pos:
            return False
        p = json.loads(pos)
        time.sleep(0.4)
        self.human_click(p["x"], p["y"])
        return True

    def wait_for(self, predicate_js: str, timeout: float = 40,
                 every: float = 0.7) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.evaljs(predicate_js):
                    return True
            except Exception:
                pass
            time.sleep(every)
        return False


#: warm profiles are kept but capped: each is ~100-200 MB, a 500-IP pool
#: would otherwise fill the disk. The oldest ones are pruned after each run.
MAX_WARM_PROFILES = 30


def _prune_profiles(root: str, keep: int = MAX_WARM_PROFILES) -> None:
    import shutil
    try:
        entries = sorted(Path(root).iterdir(),
                         key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return
    for old in entries[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def profile_dir() -> str:
    """Persistent Chrome profile root (one warm profile per exit IP).

    A brand-new profile per request is a fingerprint red flag for Google's
    risk model (no history, no cache, first-run everything). Reusing a warm
    profile per IP measurably reduces visual challenges. Override with
    BLREMOVAL_PROFILE_DIR; set it to "" to force throwaway profiles.
    """
    env = os.environ.get("BLREMOVAL_PROFILE_DIR")
    if env is not None:
        return env
    return str(Path(tempfile.gettempdir()) / "blremoval-profiles")


class Chrome:
    """Chrome behind the bridge proxy, with CDP on and a warm profile."""

    def __init__(self, bridge: Bridge, debug_port: int,
                 user_data_dir: str | None = None,
                 chrome_bin: str | None = None,
                 window_size: str = "1280,1000") -> None:
        self.bridge = bridge
        self.debug_port = debug_port
        root = user_data_dir or profile_dir()
        if root:
            # stable per-IP profile: same exit IP -> same warm fingerprint
            safe = bridge.proxy.exit_ip.replace(".", "_")
            self.dir = str(Path(root) / safe)
            self.temporary = False
        else:
            self.dir = tempfile.mkdtemp(prefix="blremoval_")
            self.temporary = True
        self.chrome_bin = chrome_bin
        self.window_size = window_size
        self.proc = None

    def start(self, url: str = "about:blank", timeout: float = 40) -> bool:
        os.makedirs(self.dir, exist_ok=True)
        self.proc = subprocess.Popen([
            find_chrome(self.chrome_bin),
            f"--user-data-dir={self.dir}",
            f"--proxy-server={self.bridge.endpoint}",
            # the CDP port and local services must NOT go through the proxy
            "--proxy-bypass-list=127.0.0.1;localhost",
            f"--remote-debugging-port={self.debug_port}",
            "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-sync",
            "--disable-component-update", "--disable-features=Translate",
            # NOT: --disable-blink-features=AutomationControlled eklenmedi.
            # Olcum: navigator.webdriver zaten False (cunki --enable-automation
            # kullanimiyoruz, saf CDP baglaniyoruz); bayrak bir sey degistir-
            # miyor ama Chrome'un sari "desteklenmeyen komut satiri isareti"
            # uyarı cubugunu tetikliyor.
            # keep the window alive if the user minimizes it while a captcha
            # waits; without this Chrome throttles/blanks occluded windows
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            f"--window-size={self.window_size}",
            url,
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        end = time.time() + timeout
        while time.time() < end:
            try:
                json.load(urllib.request.urlopen(
                    f"http://127.0.0.1:{self.debug_port}/json/version",
                    timeout=2))
                return True
            except Exception:
                time.sleep(0.5)
        return False

    def alive(self) -> bool:
        """Is the browser process still up? (cheap liveness probe)"""
        return bool(self.proc) and self.proc.poll() is None

    def stop(self) -> None:
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def cleanup(self) -> None:
        # warm profiles are KEPT on purpose (that is the point); only
        # throwaway profiles (BLREMOVAL_PROFILE_DIR="") are removed.
        if not self.temporary:
            return
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def raise_window(self) -> None:
        """Brings THIS automation window to the front.

        Two halves: CDP un-minimizes/focuses our own window (always correct,
        can never touch the user's personal Chrome), then macOS "frontmost"
        targets the process id we launched — NOT "first process named
        Google Chrome", which used to raise the user's own browser instead.
        """
        if not self.proc or not self.alive():
            return
        if sys_platform_is_mac():
            subprocess.run(
                ["osascript", "-e",
                 'tell application "System Events" to set frontmost of '
                 f'(first process whose unix id is {self.proc.pid}) to true'],
                capture_output=True)


def sys_platform_is_mac() -> bool:
    import platform
    return platform.system() == "Darwin"


# ------------------------------------------------------------ form JS
FILL_FORM_JS = """
function fillForm(sel, values) {
  var set = function (el, v) {
    var proto = el.constructor.prototype;
    var desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) { desc.set.call(el, v); } else { el.value = v; }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  var missing = [];
  Object.keys(values).forEach(function (name) {
    var el = document.querySelector(sel(name));
    if (!el) { missing.push(name); return; }
    set(el, values[name]);
  });
  return JSON.stringify({ok: missing.length === 0, missing: missing});
}
"""

RECAPTCHA_STATE_JS = """
(function () {
  var w = document.querySelector('.g-recaptcha');
  var f = w ? w.querySelector('iframe') : null;
  var r = f ? f.getBoundingClientRect() : null;
  var ta = document.getElementById('g-recaptcha-response');
  var t = ta ? ta.value : '';
  if (!t && window.grecaptcha) { try { t = grecaptcha.getResponse(0) || ''; } catch (e) {} }
  var challenge = null;
  try {
    var ifr = document.querySelectorAll(
      'iframe[title*="challenge"], iframe[src*="bframe"]');
    if (ifr.length) {
      var q = ifr[ifr.length - 1].getBoundingClientRect();
      challenge = {x: Math.round(q.left), y: Math.round(q.top),
                   w: Math.round(q.width), h: Math.round(q.height)};
    }
  } catch (e) {}
  return JSON.stringify({
    rect: r ? {x: Math.round(r.left), y: Math.round(r.top),
               w: Math.round(r.width), h: Math.round(r.height)} : null,
    token_len: t.length, challenge: challenge, has_widget: !!w
  });
})()
"""

# reCAPTCHA v2 standard widget: centre of the checkbox in the 304x78 iframe
RECAPTCHA_CHECKBOX_OFFSET = (26, 26)


def recaptcha_state(cdp: CDP) -> dict:
    return json.loads(cdp.evaljs(RECAPTCHA_STATE_JS))


class BrowserGone(RuntimeError):
    """The automation Chrome died while we were waiting for a token.

    Raised instead of silently polling a corpse: the old behaviour waited out
    the whole manual timeout (30 min) against a dead CDP socket, and the
    "solve it by hand" window never appeared. The runner catches this,
    restarts the browser and retries the IP once.
    """


def wait_recaptcha_token(cdp: CDP, timeout: float,
                         alive=None) -> dict | None:
    """Polls until a token is produced; returns None on timeout.

    `alive` (optional callable) is checked on every consecutive poll error;
    when it reports False, BrowserGone is raised immediately.
    """
    end = time.time() + timeout
    errors = 0
    while time.time() < end:
        try:
            state = recaptcha_state(cdp)
            errors = 0
            if state["token_len"] > 30:
                return state
        except Exception:
            errors += 1
            # 3 straight failures = the socket/browser is gone, not a slow page
            if errors >= 3 and alive is not None and not alive():
                raise BrowserGone("automation Chrome died while waiting")
        time.sleep(0.7)
    return None
