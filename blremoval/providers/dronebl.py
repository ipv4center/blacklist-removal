"""DroneBL (dnsbl.dronebl.org) — form adapter that requires a browser.

Mechanism: every record has an incident ID and the removal form has three
traps. You can't submit the form without getting past all of them:

  1. REFERER CHECK
     Going to `/remove?incident=N` with `Page.navigate` does NOT carry a
     Referer header and the server rejects you:
         "Nice try, but thats not the way we roll nowadays. (REF)"
     The code in parentheses says why you were rejected: REF=referer,
     SES=session.
     FIX: click the real "request removal" link on the /lookup page with a
     real mouse (Chrome sends a natural referer).

  2. reCAPTCHA v2 (checkbox)
     The token cannot be produced externally; curl POSTs are always rejected.
     FIX: real Chrome, through the target IP's proxy.
     Experience: from a quality proxy pool the checkbox passes with ONE CLICK,
     a visual challenge almost never appears (27/27 observations).

  3. RECORD STATE
     Once a request is accepted the link becomes "pending removal" and is NOT
     CLICKABLE. When the record is actually gone it becomes "listing not
     active". Both mean "don't touch"; retrying is pointless. `discover()`
     returns only clickable links.

Also: an IP can have MORE THAN ONE record and the operator says "you must
remove all of them". `discover()` returns all of them.
"""
from __future__ import annotations

import re
import time

from ..config import Proxy
from .base import Provider, Result, Task

BASE = "https://www.dronebl.org"
FORM_MARKER = "Manual removal request form"
#: the reCAPTCHA site key on the form (public info, sitting openly on the page)
SITEKEY = "6LeGBBgTAAAAACzoL7xOtpzuDsCn1-s-tzWVde4B"


class DroneblProvider(Provider):
    name = "dronebl"
    zone = "dnsbl.dronebl.org"
    requires_browser = True
    requires_own_exit_ip = True

    # -------------------------------------------------- discovery
    def discover(self, ip: str, proxy: Proxy) -> list[Task]:
        """Lists the REMOVABLE incidents from the lookup page.

        Rows with 'pending removal' and 'listing not active' are filtered out
        automatically because they carry no link.
        """
        from ..net import curl_via
        html = curl_via(proxy.curl_url, f"{BASE}/lookup?ip={ip}", timeout=30)
        return [Task(ip=ip, ref=inc) for inc in self._incidents(html)]

    @staticmethod
    def _incidents(html: str) -> list[str]:
        out = []
        for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S):
            m = re.search(r"/remove\?incident=(\d+)", row)
            if m:
                out.append(m.group(1))
        return out

    def check_state(self, ip: str, proxy: Proxy) -> str:
        from ..net import curl_via
        html = curl_via(proxy.curl_url, f"{BASE}/lookup?ip={ip}", timeout=30)
        if not html:
            return "error"
        if "listing not active" in html:
            return "not active"
        if "pending removal" in html:
            return "pending"
        if "/remove?incident=" in html:
            return "listed"
        if "There are listings for" not in html:
            return "clean"
        return "unknown"

    # -------------------------------------------------- delist
    def delist_browser(self, task: Task, proxy: Proxy, session) -> Result:
        """session: BrowserSession (bridge + Chrome + CDP in one place)."""
        cdp = session.cdp
        ip, inc = task.ip, task.ref

        # 1) go to lookup (the server marks this IP as "seen")
        cdp.goto(f"{BASE}/lookup?ip={ip}", settle=2.0)

        # 2) form: MUST go by clicking the link (for the referer)
        if not cdp.click_link(f'a[href="/remove?incident={inc}"]'):
            return Result(task, False, "link",
                          "no link (probably already pending/not active)",
                          str(proxy))
        for _ in range(25):
            if FORM_MARKER in cdp.body_text():
                break
            time.sleep(0.6)

        body = cdp.body_text()
        if FORM_MARKER not in body:
            why = "Nice try (referer/session)" if "Nice try" in body else "no form"
            return Result(task, False, "form", why, str(proxy))

        # 3) fill the fields
        filled = session.fill_form({
            "name": self.submitter_name,
            "email": self.submitter_email,
            "notes": self.notes,
        })
        if not filled:
            return Result(task, False, "fill", "form fields not found",
                          str(proxy))

        # 4) reCAPTCHA
        state, err = session.solve_recaptcha()
        if err:
            return Result(task, False, "captcha", err, str(proxy))

        if not session.dry_run:
            # 5) submit
            if not session.click_submit():
                return Result(task, False, "submit", "button not found",
                              str(proxy))
            verdict = self._read_verdict(cdp)
            if verdict == "unclear":
                # DroneBL's success page wording changes over time. Instead
                # of trusting the text, ask the lookup page what happened:
                # pending / not active / clean all mean the request landed.
                time.sleep(2)
                state = self.check_state(ip, proxy)
                if state in ("pending", "not active", "clean"):
                    return Result(task, True, "submit",
                                  f"accepted (state: {state})", str(proxy))
                verdict = f"unclear (state: {state})"
            ok = verdict == "accepted"
            return Result(task, ok, "submit", verdict, str(proxy))

        return Result(task, True, "dry-run",
                      f"captcha passed (token {state['token_len']} chars)",
                      str(proxy))

    @staticmethod
    def _read_verdict(cdp, timeout: float = 25) -> str:
        end = time.time() + timeout
        while time.time() < end:
            time.sleep(0.8)
            text = cdp.body_text()
            low = text.lower()
            if "has been sent" in low or "dealt with shortly" in low \
                    or "thank you" in low:
                return "accepted"
            if "nice try" in text:
                return "rejected (nice try)"
            if "captcha" in low and any(k in low for k in
                                        ("fail", "invalid", "please")):
                m = re.search(r"[^\n]*[Cc]aptcha[^\n]*", text)
                return "captcha rejected: " + (m.group(0).strip()[:70]
                                               if m else "?")
        return "unclear"
