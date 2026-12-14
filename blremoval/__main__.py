"""blremoval command line.

  python -m blremoval init-creds --from proxies.tsv --gateway 1.2.3.4
  python -m blremoval verify --ip 203.0.113.10
  python -m blremoval scan  --ips data/ips.txt
  python -m blremoval delist --provider s5h --ips data/ips.txt
  python -m blremoval delist --provider dronebl --ips data/ips.txt --go
  python -m blremoval recheck --ips data/ips.txt --watch 300
"""
from __future__ import annotations

import argparse
import csv
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__, providers
from .config import (DEFAULT_CREDS, DEFAULT_IPS, DEFAULT_NOTES,
                     load_pool, read_ips, write_ips)
from .net import scan, verify_exit
from .runner import RunOptions, run


# ---------------------------------------------------------------- ortak
def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--creds", default=str(DEFAULT_CREDS),
                   help="proxy credentials TSV file (default: data/proxy-creds.tsv)")
    p.add_argument("--gateway", default=None,
                   help="proxy server (can also be given as '# gateway:' in the TSV)")


def _pool(args) -> "object":
    pool = load_pool(args.creds, gateway=args.gateway)
    if not len(pool):
        sys.exit("proxy pool is empty — create it with init-creds")
    return pool


# ---------------------------------------------------------------- init-creds
def cmd_init_creds(a) -> None:
    """Builds a credentials file from a proxy provider table.

    Input: tab- or whitespace-separated; columns are flexible. Fields looked
    for: exit IP (or 'IP'), port, username, password.
    If the provider has a "Proxy String" column (user:pass@gw:port), that is
    enough on its own.
    """
    rows = []
    gateway_hint = ""
    for raw in Path(a.source).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.lower().startswith(("ip, port", "port\tçıkış", "port\texit",
                                                "port\tçıkış ip")):
            continue
        cols = line.split("\t") if "\t" in line else line.split()
        rec = _parse_proxy_row(cols)
        if not rec:
            continue
        exit_ip, port, user, pw, gw = rec
        gateway_hint = gateway_hint or gw
        rows.append((exit_ip, port, user, pw))

    if not rows:
        sys.exit("no records could be extracted — check the input format")

    gateway = a.gateway or gateway_hint
    if not gateway:
        sys.exit("gateway not found: provide it with --gateway")

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    seen = set()
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("# blremoval proxy credentials file — SENSITIVE, do not share!\n")
        fh.write(f"# gateway: {gateway}\n")
        fh.write("# exit_ip\tport\tusername\tpassword\n")
        for exit_ip, port, user, pw in rows:
            if exit_ip in seen:
                continue
            seen.add(exit_ip)
            fh.write(f"{exit_ip}\t{port}\t{user}\t{pw}\n")
    out.chmod(0o600)

    print(f"{len(seen)} proxy records written -> {out} (chmod 600)")
    print(f"gateway: {gateway}")
    print("\nNEXT STEP — verify the exit IPs really match:")
    print(f"  python -m blremoval verify --all")
    print("\nNEVER commit this file; .gitignore covers it.")


def _parse_proxy_row(cols: list[str]):
    """Extracts (ip, port, user, pass, gw) from various provider table formats."""
    ip = port = user = pw = gw = ""

    # a 'user:pass@gateway:port' proxy string is the most reliable hint
    for c in cols:
        if "@" in c and ":" in c:
            try:
                creds, hostport = c.rsplit("@", 1)
                user, _, pw = creds.partition(":")
                gw, _, port = hostport.partition(":")
            except ValueError:
                continue

    def is_ip(v: str) -> bool:
        parts = v.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                       for p in parts)

    ips = [c for c in cols if is_ip(c)]
    if ips:
        # the exit IP is usually the one that differs from the gateway
        cand = [x for x in ips if x != gw]
        ip = cand[0] if cand else ips[0]
    if not port:
        for c in cols:
            if c.isdigit() and 1 <= int(c) <= 65535:
                port = c
                break
    if not user:
        for c in cols:
            if "_" in c and not is_ip(c) and "@" not in c:
                user = c
                break
    if not pw:
        for c in cols:
            if len(c) >= 8 and c.isalnum() and not is_ip(c) and c != user:
                pw = c
                break
    if not (ip and port and user and pw):
        return None
    return ip, port, user, pw, gw


# ---------------------------------------------------------------- verify
def cmd_verify(a) -> None:
    """Verifies that each proxy really exits as its own IP.

    This is the command to run BEFORE delist. A wrong match = sending a
    request to the wrong IP.
    """
    pool = _pool(a)
    ips = read_ips(a.ips) if a.ips else pool.ips()
    if a.all:
        ips = pool.ips()
    if a.only:
        ips = [i for i in ips if i == a.only] or [a.only]
    if a.limit:
        ips = ips[: a.limit]

    print(f"verifying {len(ips)} proxies (gateway {pool.gateway}, "
          f"{a.workers} parallel)\n")

    def one(ip: str):
        proxy = pool.get(ip)
        if not proxy:
            return ip, False, "no proxy in pool"
        ok, seen = verify_exit(proxy, ip)
        return ip, ok, ("OK" if ok else f"seen: {seen or '-'}")

    good, bad = [], []
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for n, (ip, ok, msg) in enumerate(ex.map(one, ips), 1):
            print(f"[{n}/{len(ips)}] {ip:<16} {'OK' if ok else 'MISMATCH'}"
                  f"{'' if ok else '  ' + msg}")
            (good if ok else bad).append(ip if ok else (ip, msg))

    print(f"\n=== SUMMARY ===  good={len(good)}  broken={len(bad)}")
    if bad:
        print("Broken/mismatched records are ALWAYS skipped during delist.")
        if a.out:
            write_ips(a.out, good, "verified proxy exit IPs")
            print(f"Correct ones written: {a.out}")
        sys.exit(1)


# ---------------------------------------------------------------- scan
def cmd_scan(a) -> None:
    """Queries IPs against DNSBL zones (does NOT require a proxy)."""
    zones = providers.all_zones()
    if a.provider:
        zones = {k: v for k, v in zones.items() if k in a.provider}
    ips = read_ips(a.ips)
    print(f"{len(ips)} IP x {len(zones)} zone: {', '.join(zones.values())}\n")

    rows = scan(ips, zones, workers=a.workers)
    listed = [r for r in rows if not r["clean"]]
    clean = [r for r in rows if r["clean"]]

    for r in rows:
        if r["clean"]:
            continue
        detail = ", ".join(f"{k}={r['provider'][k]}" for k in r["listed"])
        print(f"  LISTED {r['ip']:<16} {detail}")

    print(f"\n=== SUMMARY ===  listed={len(listed)}  clean={len(clean)}")
    if a.out:
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ip"] + list(zones))
            for r in rows:
                w.writerow([r["ip"]] + [r["provider"].get(k) or "" for k in zones])
        print(f"Written: {out}")
    if a.listed_out and listed:
        write_ips(a.listed_out, [r["ip"] for r in listed],
                  "IPs scanned and found listed")
        print(f"Listed IPs: {a.listed_out}")


# ---------------------------------------------------------------- delist
def cmd_delist(a) -> None:
    notes = Path(a.notes).read_text(encoding="utf-8").strip() if a.notes else ""
    provider = providers.get(a.provider, notes=notes,
                             submitter_name=a.name, submitter_email=a.email,
                             dry_run=not a.go)

    ips = read_ips(a.ips)
    pool = _pool(a)
    missing = pool.missing(ips)
    if missing:
        print(f"WARNING: {len(missing)} IPs have no proxy in the pool, "
              f"they will be skipped: {', '.join(missing[:8])}"
              f"{' ...' if len(missing) > 8 else ''}\n")

    run(provider, ips, pool, RunOptions(
        dry_run=not a.go, sleep=a.sleep, chrome_bin=a.chrome_bin,
        log_path=a.log, limit=a.limit, skip=a.skip, only=a.only,
        allow_manual_captcha=not a.no_ask))

    if not a.go:
        print("\nAdd --go for a real submission.")


# ---------------------------------------------------------------- recheck
def cmd_recheck(a) -> None:
    """Live DNS verification after delist; optional continuous monitoring."""
    zones = providers.all_zones()
    if a.provider:
        zones = {k: v for k, v in zones.items() if k in a.provider}
    ips = read_ips(a.ips)

    while True:
        rows = scan(ips, zones, workers=a.workers)
        still = [r for r in rows if not r["clean"]]
        print(f"\n{time.strftime('%H:%M:%S')}  total={len(rows)}  "
              f"listed={len(still)}  clean={len(rows) - len(still)}")
        for name in zones:
            hits = [r["ip"] for r in still if name in r["listed"]]
            if hits:
                print(f"  {name}: {len(hits)} -> " + ", ".join(hits[:20])
                      + (" ..." if len(hits) > 20 else ""))
        if a.out:
            with open(a.out, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["ip"] + list(zones) + ["status"])
                for r in rows:
                    w.writerow([r["ip"]]
                               + [r["provider"].get(k) or "" for k in zones]
                               + ["clean" if r["clean"] else "listed"])
        if not a.watch:
            break
        if not still:
            print("\nAll IPs are clean, stopping the watch.")
            break
        time.sleep(a.watch)


# ---------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="blremoval",
        description="DNSBL delist and verification tool (each IP via its own proxy)")
    ap.add_argument("--version", action="version", version=f"blremoval {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init-creds",
                       help="build a credentials file from a proxy provider table")
    p.add_argument("--from", dest="source", required=True,
                   help="table copied from the provider (TSV/txt)")
    p.add_argument("--gateway", default=None, help="proxy server address")
    p.add_argument("--out", default=str(DEFAULT_CREDS))
    p.set_defaults(func=cmd_init_creds)

    p = sub.add_parser("verify",
                       help="verify each proxy exits as its own IP")
    _add_common(p)
    p.add_argument("--ips", default=None)
    p.add_argument("--all", action="store_true", help="all proxies in the pool")
    p.add_argument("--only")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--workers", type=int, default=8,
                   help="parallel verification count (default: 8)")
    p.add_argument("--out", default=None, help="write the verified ones to this file")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("scan", help="query IPs against DNSBL zones")
    p.add_argument("--ips", default=str(DEFAULT_IPS))
    p.add_argument("--provider", action="append", choices=list(providers.REGISTRY))
    p.add_argument("--workers", type=int, default=20)
    p.add_argument("--out", default=None)
    p.add_argument("--listed-out", default=None,
                   help="write the listed ones to this file (delist input)")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("delist", help="send a removal request")
    _add_common(p)
    p.add_argument("--provider", required=True,
                   choices=list(providers.REGISTRY))
    p.add_argument("--ips", default=str(DEFAULT_IPS))
    p.add_argument("--notes", default=str(DEFAULT_NOTES),
                   help="form description text file")
    p.add_argument("--name", default="", help="submitter name (form)")
    p.add_argument("--email", default="", help="submitter email (form)")
    p.add_argument("--go", action="store_true",
                   help=">>> REAL SUBMISSION (default: dry-run) <<<")
    p.add_argument("--sleep", type=float, default=6.0)
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--skip", type=int, default=0)
    p.add_argument("--only")
    p.add_argument("--no-ask", action="store_true",
                   help="skip the IP if the captcha isn't passed automatically")
    p.add_argument("--chrome-bin", default=None)
    p.add_argument("--log", default=None)
    p.set_defaults(func=cmd_delist)

    p = sub.add_parser("recheck", help="live DNS check after delist")
    p.add_argument("--ips", default=str(DEFAULT_IPS))
    p.add_argument("--provider", action="append", choices=list(providers.REGISTRY))
    p.add_argument("--workers", type=int, default=20)
    p.add_argument("--watch", type=int, default=0, help="repeat every N seconds")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_recheck)

    return ap


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
