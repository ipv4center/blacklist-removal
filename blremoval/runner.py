"""Flow orchestration: IP list -> proxy verification -> delist -> log.

The order is the same for every IP (and don't break it):

    1. is the IP's proxy in the pool?             no -> SKIP
    2. does the proxy really exit as that IP?     no -> SKIP  <- safety
    3. provider.discover() -> removal units
    4. delist per unit (http or browser)
    5. log line + optional sleep

Step 2 is critical: a delist request sent through the wrong proxy means trying
to remove an IP you don't own. Some operators treat this as abuse and block the
entire pool.
"""
from __future__ import annotations

import csv
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .browser import BrowserGone
from .config import LOG_DIR, ProxyPool, ensure_dirs
from .net import verify_exit
from .providers import Provider, Result, Task
from .session import BrowserSession


@dataclass
class RunOptions:
    dry_run: bool = True
    sleep: float = 6.0
    allow_manual_captcha: bool = True
    chrome_bin: str | None = None
    log_path: str | None = None
    limit: int = 0
    skip: int = 0
    only: str | None = None
    verbose: bool = True


@dataclass
class RunReport:
    ok: list[Result] = field(default_factory=list)
    failed: list[Result] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def print_summary(self, provider_name: str) -> None:
        print("\n" + "=" * 72)
        print(f"SUMMARY [{provider_name}]  "
              f"ok={len(self.ok)}  failed={len(self.failed)}  "
              f"skipped={len(self.skipped)}")
        if self.failed:
            print("\n  Failed:")
            for r in self.failed[:25]:
                print(f"    {r.task} | {r.step} | {r.detail}")
        if self.skipped:
            print("\n  Skipped:")
            for ip, why in self.skipped[:25]:
                print(f"    {ip} | {why}")
        print("=" * 72)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class Logger:
    def __init__(self, path: str | None, provider: str) -> None:
        ensure_dirs()
        self.path = path or str(LOG_DIR / f"{provider}-{time.strftime('%Y%m%d')}.csv")
        new = not os.path.exists(self.path)
        self._fh = open(self.path, "a", newline="", encoding="utf-8")
        self._w = csv.writer(self._fh)
        if new:
            self._w.writerow(["timestamp", "provider", "ip", "ref",
                              "step", "result", "proxy_user"])

    def write(self, provider: str, task: Task, step: str, result: str,
              proxy_user: str = "") -> None:
        self._w.writerow([_now(), provider, task.ip, task.ref, step,
                          result, proxy_user])
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()


def run(provider: Provider, ips: list[str], pool: ProxyPool,
        opts: RunOptions | None = None) -> RunReport:
    opts = opts or RunOptions()
    report = RunReport()
    logger = Logger(opts.log_path, provider.name)

    if opts.only:
        ips = [i for i in ips if i == opts.only] or [opts.only]
    if opts.skip:
        ips = ips[opts.skip:]
    if opts.limit:
        ips = ips[: opts.limit]

    print("=" * 72)
    print(f"Delist: {provider.name}  |  {len(ips)} IP  |  pool: {pool.summary()}")
    print(f"Mode: {'DRY-RUN (nothing will be sent)' if opts.dry_run else '>>> REAL SUBMISSION <<<'}")
    print("=" * 72)

    try:
        for n, ip in enumerate(ips, 1):
            print(f"\n[{n}/{len(ips)}] {ip}")
            proxy = pool.get(ip)
            if not proxy:
                print("  no proxy in pool -> skipped")
                report.skipped.append((ip, "no proxy"))
                logger.write(provider.name, Task(ip), "pool", "no proxy")
                continue

            # 2) safety gate
            ok, seen = verify_exit(proxy, ip)
            if not ok:
                print(f"  exit IP not verified (seen: {seen or '-'}) -> skipped")
                report.skipped.append((ip, f"exit mismatch: {seen}"))
                logger.write(provider.name, Task(ip), "verify",
                             f"mismatch:{seen}", proxy.username)
                continue
            print(f"  exit IP verified: {seen} ({proxy})")

            # 3) discovery
            try:
                tasks = provider.discover(ip, proxy)
            except Exception as exc:
                print(f"  discover error: {exc}")
                report.failed.append(Result(Task(ip), False, "discover", str(exc)))
                continue

            if not tasks:
                print("  no removable record (clean or already queued)")
                report.skipped.append((ip, "no record/pending"))
                logger.write(provider.name, Task(ip), "discover", "no record",
                             proxy.username)
                continue
            print(f"  {len(tasks)} record(s): "
                  + ", ".join(t.ref or "-" for t in tasks))

            # 4) remove
            session = None
            try:
                if provider.requires_browser:
                    try:
                        session = BrowserSession(
                            proxy, chrome_bin=opts.chrome_bin,
                            dry_run=opts.dry_run).__enter__()
                    except Exception as exc:
                        # one dead browser must not kill the whole run
                        print(f"  browser failed to start: {exc}")
                        report.skipped.append((ip, f"browser start: {exc}"))
                        logger.write(provider.name, Task(ip), "browser",
                                     f"start failed: {exc}"[:120],
                                     proxy.username)
                        continue
                for k, task in enumerate(tasks):
                    print(f"  - {task}")
                    for attempt in range(2):
                        try:
                            if provider.requires_browser:
                                res = provider.delist_browser(task, proxy, session)
                            else:
                                res = provider.delist_http(task, proxy)
                        except BrowserGone as exc:
                            # Chrome died mid-captcha. Restart the browser and
                            # retry this IP ONCE; a second death is a failure.
                            if attempt == 0 and provider.requires_browser:
                                print("  browser died -> restarting, retrying IP")
                                logger.write(provider.name, task, "browser",
                                             "restarted", proxy.username)
                                session.__exit__(None, None, None)
                                session = BrowserSession(
                                    proxy, chrome_bin=opts.chrome_bin,
                                    dry_run=opts.dry_run).__enter__()
                                continue
                            res = Result(task, False, "browser-gone",
                                         str(exc)[:150])
                        except Exception as exc:
                            res = Result(task, False, "exception",
                                         f"{type(exc).__name__}: {exc}"[:150])
                        break
                    print(f"    -> {res.step}: {res.detail}")
                    (report.ok if res.ok else report.failed).append(res)
                    logger.write(provider.name, task, res.step, res.detail,
                                 proxy.username)
                    if k + 1 < len(tasks):
                        time.sleep(opts.sleep)
            finally:
                if session:
                    session.__exit__(None, None, None)

            if n < len(ips):
                time.sleep(opts.sleep)
    except KeyboardInterrupt:
        print("\n\nSTOPPED BY USER (Ctrl-C). Log saved.")
    finally:
        logger.close()

    # keep the warm-profile cache bounded (each profile is ~100-200 MB)
    if provider.requires_browser:
        from .browser import _prune_profiles, profile_dir
        root = profile_dir()
        if root:
            _prune_profiles(root)

    print(f"\nLog: {logger.path}")
    report.print_summary(provider.name)
    return report
