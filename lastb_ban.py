#!/usr/bin/env python3
"""lastb_ban_ufw: ban IPs from a `lastb` text dump using ufw.

Step 1 (dump):  sudo sh -c 'lastb -i -w --time-format iso > /var/log/lastb.txt'
Step 2 (ban):   sudo lastb_ban_ufw.py /var/log/lastb.txt --maxretry 5 --findtime 600 --bantime 3600

ufw has no built-in ban expiry, so bans are recorded in a state file
(default /var/lib/pyban/ufw_bans.json) and expired rules are deleted on each run.
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone

COMMENT = "pyban"
LINE = re.compile(
    r"^(?P<user>\S+)\s+\S+\s+(?P<ip>[0-9a-fA-F:.]+)\s+"
    r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)"
)


def ufw(*args):
    return subprocess.run(["ufw", "--force", *args], text=True, capture_output=True)


def ensure_active():
    out = subprocess.run(["ufw", "status"], text=True, capture_output=True).stdout
    if "Status: active" not in out:
        sys.exit("ufw is not active. Run `ufw allow OpenSSH` first, then `ufw enable`.")


def v4_rule_count():
    """ufw numbers IPv4 rules first, then IPv6; count the IPv4 ones."""
    out = subprocess.run(["ufw", "status", "numbered"], text=True, capture_output=True).stdout
    return sum(1 for l in out.splitlines()
               if re.match(r"^\[\s*\d+\]", l) and "(v6)" not in l)


class State:
    def __init__(self, path):
        self.path = path
        try:
            with open(path) as f:
                self.bans = json.load(f)  # {ip: expiry_epoch}
        except (FileNotFoundError, json.JSONDecodeError):
            self.bans = {}

    def save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.bans, f)
        os.replace(tmp, self.path)


def ban(ip, seconds, state):
    # Insert above the allow rules. IPv6 rules must sit after all IPv4 rules.
    pos = 1 if ipaddress.ip_address(ip).version == 4 else v4_rule_count() + 1
    r = ufw("insert", str(pos), "deny", "from", ip, "to", "any", "comment", COMMENT)
    if r.returncode:
        # No rules yet / position rejected: append (works if nothing allows this IP first)
        r = ufw("deny", "from", ip, "to", "any", "comment", COMMENT)
        if r.returncode == 0:
            print(f"warning: could not insert {ip} at top; appended instead", file=sys.stderr)
    if r.returncode:
        print(f"failed to ban {ip}: {r.stderr.strip() or r.stdout.strip()}")
        return False
    state.bans[ip] = time.time() + seconds
    return True


def expire(state):
    now = time.time()
    for ip, exp in list(state.bans.items()):
        if exp <= now:
            r = ufw("delete", "deny", "from", ip, "to", "any")
            # Drop from state even if the rule was already gone
            del state.bans[ip]
            print(f"unbanned {ip} (expired)" if r.returncode == 0
                  else f"{ip} expired (rule already absent)")


def parse(path, findtime, now):
    counts = Counter()
    with open(path, errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m:
                continue
            try:
                ip = str(ipaddress.ip_address(m.group("ip")))
                ts = datetime.fromisoformat(m.group("ts").replace("Z", "+00:00"))
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.astimezone()
            if (now - ts).total_seconds() <= findtime:
                counts[ip] += 1
    return counts


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", help="text file produced by lastb")
    p.add_argument("--maxretry", type=int, default=5)
    p.add_argument("--findtime", type=int, default=600)
    p.add_argument("--bantime", type=int, default=3600)
    p.add_argument("--whitelist", nargs="*", default=[])
    p.add_argument("--state", default="/var/lib/pyban/ufw_bans.json")
    p.add_argument("--dry-run", action="store_true", help="show what would be banned")
    a = p.parse_args()

    whitelist = [ipaddress.ip_network(n, strict=False)
                 for n in ["127.0.0.0/8", "::1/128", *a.whitelist]]
    counts = parse(a.file, a.findtime, datetime.now(timezone.utc))
    state = State(a.state)

    if not a.dry_run:
        ensure_active()
        #expire(state)

    for ip, n in counts.most_common():
        if n < a.maxretry:
            break
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in whitelist) or ip in state.bans:
            continue
        if a.dry_run:
            print(f"would ban {ip} ({n} failures)")
        elif ban(ip, a.bantime, state):
            print(f"banned {ip} ({n} failures)")

    if not a.dry_run:
        state.save()


if __name__ == "__main__":
    if os.geteuid() != 0 and "--dry-run" not in sys.argv:
        sys.exit("run as root")
    main()
