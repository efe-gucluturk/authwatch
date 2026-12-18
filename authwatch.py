#!/usr/bin/env python3
"""authwatch - SSH (sshd) auth.log dosyasında kaba kuvvet ve parola püskürtme (spray) arar.

Sadece okur; ağa bağlanmaz, IP engellemez. Sadece standart kütüphane.
Tespitler:
  - brute-force : aynı IP kısa sürede çok sayıda başarısız deneme
  - spray       : aynı IP çok sayıda FARKLI kullanıcıyı dener
  - compromise  : bir IP'nin başarısız denemelerinden sonra başarılı girişi (EN KRİTİK)
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

MAX_BYTES = 200 * 1024 * 1024
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s")
FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")


@dataclass
class Event:
    when: datetime
    ip: str
    user: str
    ok: bool


def clean(s: str, n: int = 60) -> str:
    return CTRL.sub("?", s)[:n]


def parse(lines, year: int) -> list[Event]:
    events: list[Event] = []
    for line in lines:
        tm = TS.match(line)
        if not tm:
            continue
        try:
            when = datetime.strptime(f"{year} {' '.join(tm.group('ts').split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        for rx, ok in ((OK, True), (FAIL, False)):
            m = rx.search(line)
            if m:
                events.append(Event(when, m.group("ip"), m.group("user"), ok))
                break
        else:
            m = INVALID.search(line)
            if m:
                events.append(Event(when, m.group("ip"), m.group("user"), False))
    return events


def detect(events: list[Event], threshold: int = 5, window_min: int = 10, spray_users: int = 4) -> list[dict]:
    window = timedelta(minutes=window_min)
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.when):
        by_ip[e.ip].append(e)
    alerts: list[dict] = []
    for ip, evs in by_ip.items():
        fails = [e for e in evs if not e.ok]
        # kayan pencere: pencere içinde eşik aşıldı mı
        j = 0
        burst = None
        for i, e in enumerate(fails):
            while e.when - fails[j].when > window:
                j += 1
            if i - j + 1 >= threshold:
                burst = (fails[j].when, e.when, i - j + 1)
        if burst:
            alerts.append({"type": "brute-force", "ip": ip, "count": burst[2], "first": burst[0], "last": burst[1]})
        users = {e.user for e in fails}
        if len(users) >= spray_users:
            alerts.append({"type": "spray", "ip": ip, "count": len(users), "first": fails[0].when, "last": fails[-1].when})
        for e in evs:
            if e.ok:
                prior = [f for f in fails if f.when <= e.when and e.when - f.when <= window * 6]
                if len(prior) >= max(3, threshold // 2):
                    alerts.append({"type": "compromise", "ip": ip, "count": len(prior), "first": prior[0].when,
                                   "last": e.when, "user": e.user})
                    break
    order = {"compromise": 0, "brute-force": 1, "spray": 2}
    return sorted(alerts, key=lambda a: (order[a["type"]], -a["count"]))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="auth.log kaba kuvvet / spray / ele geçirme tespiti (sadece okur)")
    ap.add_argument("log", type=Path)
    ap.add_argument("--year", type=int, default=datetime.now().year, help="syslog satırlarında yıl yok; varsayılan bu yıl")
    ap.add_argument("--esik", type=int, default=5, help="penceredeki başarısız deneme eşiği")
    ap.add_argument("--pencere", type=int, default=10, help="pencere (dakika)")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.log.stat().st_size > MAX_BYTES:
            raise ValueError("dosya çok büyük")
        with args.log.open(encoding="utf-8", errors="replace") as fh:
            events = parse(fh, args.year)
    except (OSError, ValueError):
        print("Hata: log okunamadı.", file=sys.stderr)
        return 2
    alerts = detect(events, args.esik, args.pencere)
    print(f"{len(events)} olay okundu.")
    for a in alerts:
        extra = f" kullanıcı={clean(a['user'])}" if "user" in a else ""
        print(f"[{a['type'].upper():<11}] {clean(a['ip'], 45)} adet={a['count']} {a['first']:%d %b %H:%M:%S} -> {a['last']:%H:%M:%S}{extra}")
    if not alerts:
        print("Uyarı yok.")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
