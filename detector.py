"""Detect suspicious logins. Log line: 2026-01-01T10:00:00 FAIL sara 10.0.0.5"""
import sys
from collections import defaultdict
from datetime import datetime, timedelta


def parse(line):
    parts = line.split()
    if len(parts) != 4 or parts[1] not in ("OK", "FAIL"):
        return None
    try:
        when = datetime.fromisoformat(parts[0])
    except ValueError:
        return None
    return when, parts[1], parts[2], parts[3]


def detect(lines, limit=5, window=timedelta(minutes=5)):
    failures = defaultdict(list)
    alerts, flagged = [], set()
    events = sorted(e for e in map(parse, lines) if e)
    for when, status, user, ip in events:
        recent = [t for t in failures[ip] if when - t <= window]
        if status == "FAIL":
            recent.append(when)
            if len(recent) >= limit and ip not in flagged:
                flagged.add(ip)
                alerts.append(("BRUTE_FORCE", ip, user))
        elif len(recent) >= limit:
            alerts.append(("POSSIBLE_BREACH", ip, user))
        failures[ip] = recent
    return alerts


if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        for kind, ip, user in detect(f):
            print(f"{kind}: ip={ip} user={user}")
