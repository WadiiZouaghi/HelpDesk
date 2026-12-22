#!/usr/bin/env python3
"""Authenticated OWASP ZAP scan of a running HelpDesk instance (§4.6).

Runs inside the ghcr.io/zaproxy/zaproxy image, against an environment we own
(ephemeral CI services or the local stack) — never against a third party.

1. waits for the target's /healthz,
2. logs in as a regular user and captures the session cookie,
3. runs zap-full-scan.py (spider + active scan) with that cookie injected
   on every request (ZAP "replacer" rule) so the scan is authenticated,
4. applies the DAST policy to the JSON report:
     --mode gate            fail if any High-risk alert remains (default),
     --mode expect-findings fail if NO Medium/High alert is found — used on the
                            v0 baseline to prove the scanner does detect flaws.
"""
import argparse
import http.cookiejar
import json
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

RISK = {3: "High", 2: "Medium", 1: "Low", 0: "Info"}


def wait_until_up(base, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(base + "/healthz", timeout=3) as resp:
                if resp.status == 200:
                    return
        except Exception:
            pass
        time.sleep(2)
    sys.exit(f"target {base} not reachable after {timeout}s")


def login(base, user, password):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    page = opener.open(base + "/login", timeout=10).read().decode("utf-8", "replace")
    form = {"username": user, "password": password}
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)
    if token:                       # v1 has CSRF tokens, v0 does not
        form["csrf_token"] = token.group(1)
    opener.open(base + "/login", data=urllib.parse.urlencode(form).encode(), timeout=10)
    landing = opener.open(base + "/tickets", timeout=10)
    if "/login" in landing.geturl():
        sys.exit("authentication failed: check the test account")
    session = next((c.value for c in jar if c.name == "session"), None)
    if not session:
        sys.exit("no session cookie after login")
    return f"session={session}"


def replacer(cookie):
    rule = "replacer.full_list(0)"
    return " ".join([
        f"-config {rule}.description=auth-cookie",
        f"-config {rule}.enabled=true",
        f"-config {rule}.matchtype=REQ_HEADER",
        f"-config {rule}.matchstr=Cookie",
        f"-config {rule}.regex=false",
        f"-config {rule}.replacement={cookie}",
    ])


def summarise(report_path):
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    alerts = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            alerts.append({
                "id": alert.get("pluginid"),
                "name": alert.get("name") or alert.get("alert"),
                "risk": int(alert.get("riskcode", 0)),
                "count": int(alert.get("count", len(alert.get("instances", [])))),
                "example": (alert.get("instances") or [{}])[0].get("uri", ""),
                "param": (alert.get("instances") or [{}])[0].get("param", ""),
            })
    alerts.sort(key=lambda a: (-a["risk"], a["name"]))
    return alerts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="alice123")      # seeded demo account
    ap.add_argument("--report", default="zap-report")
    ap.add_argument("--mode", choices=["gate", "expect-findings"], default="gate")
    ap.add_argument("--spider-minutes", default="2")
    ap.add_argument("--max-minutes", default="15")
    args = ap.parse_args()

    base = args.target.rstrip("/")
    wait_until_up(base, 180)
    cookie = login(base, args.user, args.password)
    print(f"[dast] authenticated as '{args.user}' on {base}", flush=True)

    cmd = ["/zap/zap-full-scan.py", "-t", base + "/tickets",
           "-m", args.spider_minutes, "-T", args.max_minutes,
           "-J", f"{args.report}.json", "-r", f"{args.report}.html",
           "-w", f"{args.report}.md", "-I", "-z", replacer(cookie)]
    subprocess.run(cmd, check=False)

    alerts = summarise(Path("/zap/wrk") / f"{args.report}.json")
    print("\n[dast] Résumé des alertes ZAP")
    print(f"{'Risque':<8} {'Nb':>4}  Alerte  (exemple)")
    for a in alerts:
        where = f"{a['example']}" + (f"  param={a['param']}" if a["param"] else "")
        print(f"{RISK[a['risk']]:<8} {a['count']:>4}  {a['name']}  ({where})")
    high = [a for a in alerts if a["risk"] == 3]
    medium_plus = [a for a in alerts if a["risk"] >= 2]

    if args.mode == "gate":
        if high:
            print(f"\n[dast] ÉCHEC : {len(high)} alerte(s) High — le déploiement est bloqué.")
            return 1
        print(f"\n[dast] OK : aucune alerte High ({len(medium_plus)} Medium à suivre).")
        return 0
    if not medium_plus:
        print("\n[dast] ÉCHEC : aucune faille détectée sur la base vulnérable — le scanner n'est pas fiable.")
        return 1
    print(f"\n[dast] OK : {len(high)} High / {len(medium_plus) - len(high)} Medium détectées sur la base v0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
