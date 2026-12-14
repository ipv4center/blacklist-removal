"""Browser session for one IP: bridge + Chrome + CDP + captcha solving.

Provider adapters (`providers/`) use this object; Chrome/CDP details stay here.

MANUAL CAPTCHA EXPERIENCE
    If Google shows a visual challenge: Chrome is brought to the front and a
    warning is printed to the terminal. The user does NOT press ENTER — the
    moment the token is produced (polled every 0.7s) the flow continues ON ITS
    OWN.
"""
from __future__ import annotations

import json
import random
import time

from .browser import (CDP, Chrome, FILL_FORM_JS, RECAPTCHA_CHECKBOX_OFFSET,
                      recaptcha_state, wait_recaptcha_token)
from .config import Proxy
from .net import Bridge, free_port

#: form field name -> CSS selector generator
DEFAULT_SELECTOR = "input[name={name}], textarea[name={name}]"


class BrowserSession:
    def __init__(self, proxy: Proxy, debug_port: int | None = None,
                 chrome_bin: str | None = None, dry_run: bool = False,
                 selector: str = DEFAULT_SELECTOR,
                 log=print) -> None:
        self.proxy = proxy
        self.debug_port = debug_port or free_port(19300)
        self.chrome_bin = chrome_bin
        self.dry_run = dry_run
        self.selector = selector
        self.log = log
        self.bridge: Bridge | None = None
        self.chrome: Chrome | None = None
        self.cdp: CDP | None = None

    # -------------------------------------------------- lifecycle
    def __enter__(self) -> "BrowserSession":
        self.bridge = Bridge(self.proxy, free_port(18800))
        self.bridge.start()
        self.chrome = Chrome(self.bridge, self.debug_port,
                             chrome_bin=self.chrome_bin)
        if not self.chrome.start():
            raise RuntimeError("failed to start Chrome "
                               "(point BLREMOVAL_CHROME to the path)")
        self.cdp = CDP(self.debug_port)
        self.cdp.connect()
        time.sleep(1.5)
        return self

    def __exit__(self, *exc) -> None:
        if self.cdp:
            self.cdp.close()
        if self.chrome:
            self.chrome.stop()
            self.chrome.cleanup()

    # -------------------------------------------------- form
    def fill_form(self, values: dict[str, str]) -> bool:
        """Writes a name -> value map into the form (React-compatible setter)."""
        res = self.cdp.evaljs(
            f"({FILL_FORM_JS})(function(n){{return {json.dumps(self.selector)}"
            ".replaceAll('{name}', n);}, "
            f"{json.dumps(values)})")
        out = json.loads(res)
        if not out.get("ok"):
            self.log(f"    missing field: {out.get('missing')}")
        return bool(out.get("ok"))

    def click_submit(self, name: str = "ok") -> bool:
        pos = self.cdp.evaljs(
            "(function(){var b=document.querySelector('input[name=%s]"
            ",button[name=%s],button[type=submit]');"
            "if(!b) return '';"
            "b.scrollIntoView({block:'center'});"
            "var r=b.getBoundingClientRect();"
            "return JSON.stringify({x:Math.round(r.left+r.width/2),"
            "y:Math.round(r.top+r.height/2)});})()"
            % (json.dumps(name), json.dumps(name)))
        if not pos:
            return False
        p = json.loads(pos)
        self.cdp.human_click(p["x"], p["y"])
        return True

    # -------------------------------------------------- captcha
    def solve_recaptcha(self, auto_timeout: float = 12,
                        manual_timeout: float = 1800,
                        allow_manual: bool = True
                        ) -> tuple[dict | None, str | None]:
        """Solves the reCAPTCHA v2 checkbox. Returns (state, error).

        If it isn't passed automatically, asks the user and silently polls for
        the token.
        """
        cdp = self.cdp
        alive = self.chrome.alive if self.chrome else None
        state = recaptcha_state(cdp)
        if not state["has_widget"]:
            return None, "no reCAPTCHA widget"
        if state["token_len"] > 30:
            return state, None

        # Human warm-up: a page opened and clicked within ~2s is the single
        # cheapest signal Google uses to serve an image challenge. Read the
        # page (scroll a little), wait a random 2-5s BEFORE the first click.
        self._human_warmup(cdp)
        state = recaptcha_state(cdp)   # re-measure: scrolling moved the widget

        for attempt in (1, 2):
            rect = state["rect"]
            if not rect:
                time.sleep(1.5)
                state = recaptcha_state(cdp)
                continue
            dx, dy = RECAPTCHA_CHECKBOX_OFFSET
            x, y = rect["x"] + dx, rect["y"] + dy
            self.log(f"    clicking captcha ({x},{y}) attempt {attempt}")
            cdp.human_click(x, y)
            got = wait_recaptcha_token(cdp, auto_timeout, alive=alive)
            if got:
                return got, None
            state = recaptcha_state(cdp)
            if attempt == 1:
                self.log("    no token yet, retrying...")
                time.sleep(random.uniform(1.0, 2.0))

        if not allow_manual:
            return None, "captcha not passed automatically (--no-ask)"

        self._ask_manual(state)
        # BrowserGone (if Chrome dies now) intentionally propagates: the
        # runner restarts the browser and retries this IP once.
        got = wait_recaptcha_token(cdp, manual_timeout, alive=alive)
        if not got:
            return None, f"no token produced within {int(manual_timeout)}s"
        self.log("    captcha solved, continuing...")
        return got, None

    @staticmethod
    def _human_warmup(cdp) -> None:
        """Random dwell + small scrolls before touching the checkbox."""
        try:
            for _ in range(random.randint(2, 4)):
                cdp.evaljs(f"window.scrollBy(0, {random.randint(60, 220)})")
                time.sleep(random.uniform(0.25, 0.6))
            cdp.evaljs("window.scrollTo(0, 0)")
        except Exception:
            pass
        time.sleep(random.uniform(2.0, 5.0))

    def _ask_manual(self, state: dict) -> None:
        bar = "=" * 70
        self.log(f"\n{bar}")
        self.log("  >>> CAPTCHA MUST BE SOLVED BY HAND")
        if state.get("challenge"):
            self.log("  Google opened an image-selection challenge.")
        else:
            self.log("  Checkbox was clicked but Google produced no token.")
        self.log("  Chrome window comes to the front -> solve the captcha.")
        self.log("  The moment it is solved it continues automatically (no ENTER).")
        self.log(bar)
        # CDP half first (un-minimize/focus OUR window, never the user's
        # personal Chrome), then the macOS process-level raise.
        try:
            self.cdp.bring_to_front()
        except Exception:
            pass
        if self.chrome:
            self.chrome.raise_window()
