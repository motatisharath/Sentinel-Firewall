"""Read-only Windows hotspot telemetry and local WSL console state."""
from collections import deque
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import socket
from threading import RLock
import time

import psutil

DEFAULT_FILE = "/mnt/d/Projects/sentinel-runtime/hotspot.json"
COUNTERS = ("upload_packets", "download_packets", "upload_bytes", "download_bytes")
RATES = ("upload_bytes_per_second", "download_bytes_per_second")
LOCK = RLock()
HISTORY = deque(maxlen=180)
EVENTS = deque(maxlen=150)
SESSION_ID = None
LAST_SAMPLE = None
LAST_HEALTH = None
OBSERVED = set()


def bounded_number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or value > 1e18:
        raise ValueError("Invalid number")
    return value


def safe_name(value):
    return "".join(c for c in value if c.isprintable()).strip()[:80] if isinstance(value,str) else None


def safe_mac(value):
    if not isinstance(value,str):return None
    value=value.replace("-",":").lower()
    if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",value) and value!="00:00:00:00:00:00" and not int(value[:2],16)&1:return value
    return None


def sample_history(data, stamp):
    rows=[]
    previous=None
    raw=data.get("history",[])
    if not isinstance(raw,list):return rows
    for row in raw[-180:]:
        try:
            dt=datetime.fromisoformat(row["time"])
            if dt.tzinfo is None or dt>stamp or (previous and dt<=previous):continue
            rows.append(dict(time=dt.isoformat(),download=bounded_number(row["download"]),upload=bounded_number(row["upload"])))
            previous=dt
        except (TypeError,ValueError,KeyError,OverflowError):pass
    return rows


def read_hotspot(path=None, now=None):
    now = time.time() if now is None else now
    path = Path(path or os.environ.get("SENTINEL_HOTSPOT_STATE", DEFAULT_FILE))
    unavailable = dict(available=False, live=False, status="unavailable", gateway=None, network=None,
                       interface=None, observed_clients=0, clients=[], timestamp=None, age_seconds=None,
                       session_id=None, samples=[], sample_interval=None, totals={key: None for key in COUNTERS + RATES})
    try:
        with path.open("rb") as f:
            raw = f.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("Telemetry too large")
        data = json.loads(raw)
        if data.get("schema_version") != 2 or data.get("status") not in ("running", "complete", "error"):
            raise ValueError("Unsupported schema")
        stamp = datetime.fromisoformat(data["updated_at"])
        if stamp.tzinfo is None:
            raise ValueError("Missing timezone")
        age = now - stamp.timestamp()
        net = ipaddress.IPv4Network(data["network"])
        gateway = ipaddress.IPv4Address(data["gateway"])
        if gateway not in net:
            raise ValueError("Invalid gateway")
        live = data["status"] == "running" and -5 <= age <= 10
        clients = []
        seen = set()
        rows = data["clients"]
        if not isinstance(rows, list) or len(rows) > 4096:
            raise ValueError("Invalid client list")
        for row in rows:
            ip = ipaddress.IPv4Address(row["ip"])
            if ip not in net or ip in (gateway, net.network_address, net.broadcast_address) or ip in seen:
                raise ValueError("Invalid client address")
            seen.add(ip)
            last_seen = bounded_number(row["last_seen"])
            clients.append(dict(ip=str(ip), last_seen=last_seen, mac=safe_mac(row.get("mac")), hostname=safe_name(row.get("hostname")),
                                hostname_source=row.get("hostname_source") if row.get("hostname_source") in ("DHCP","Reverse DNS") else None, recently_active=live and 0 <= now-last_seen <= 60,
                                **{key: bounded_number(row[key]) for key in COUNTERS},
                                **{key: bounded_number(row[key]) if live else None for key in RATES}))
        totals = {key: sum(row[key] for row in clients) for key in COUNTERS}
        totals.update({key: sum(row[key] for row in clients) if live else None for key in RATES})
        return dict(available=True, live=live, status=data["status"] if live or data["status"] != "running" else "stale",
                    gateway=str(gateway), network=str(net), interface=str(data.get("interface",""))[:100],
                    observed_clients=len(clients), clients=clients, timestamp=stamp.isoformat(),
                    age_seconds=round(age,1), samples=sample_history(data,stamp), sample_interval=data.get("sample_interval") if type(data.get("sample_interval")) in (float,int) and .25<=data["sample_interval"]<=5 else None, session_id=str(data.get("session_id",""))[:80], totals=totals)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return unavailable


def record_event(kind, message, now):
    EVENTS.appendleft(dict(kind=kind, message=message, time=datetime.fromtimestamp(now, timezone.utc).isoformat()))


def monitor_state(hotspot, now=None):
    """Keep session history and operational events; no packet content or attack claims."""
    global SESSION_ID, LAST_SAMPLE, LAST_HEALTH, OBSERVED
    now = time.time() if now is None else now
    with LOCK:
        health = "live" if hotspot["live"] else hotspot["status"]
        if health != LAST_HEALTH:
            record_event("Agent", "Hotspot telemetry is live." if health == "live" else "Hotspot telemetry is " + health + ".", now)
            LAST_HEALTH = health
        if hotspot["available"]:
            sid = hotspot["session_id"]
            if sid != SESSION_ID:
                SESSION_ID, LAST_SAMPLE = sid, None
                HISTORY.clear()
                OBSERVED.clear()
                record_event("Session", "New monitoring session observed.", now)
            for row in hotspot["clients"]:
                if row["ip"] not in OBSERVED:
                    OBSERVED.add(row["ip"])
                    record_event("Device", "Observed IPv4 client " + row["ip"] + ".", now)
            if hotspot["live"] and (LAST_SAMPLE is None or hotspot["timestamp"]>LAST_SAMPLE):
                samples=hotspot.get("samples") or [dict(time=hotspot["timestamp"],
                    download=hotspot["totals"]["download_bytes_per_second"],
                    upload=hotspot["totals"]["upload_bytes_per_second"])]
                for row in samples:
                    if LAST_SAMPLE is None or row["time"]>LAST_SAMPLE:
                        HISTORY.append(row)
                        LAST_SAMPLE=row["time"]
        return list(HISTORY), list(EVENTS)


def system_summary():
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    return dict(hostname=socket.gethostname(), os=platform.system() + " " + platform.release(),
                python=platform.python_version(), cpu=round(psutil.cpu_percent(interval=.08),1),
                ram=round(ram.percent,1), ram_used=ram.used, ram_total=ram.total,
                disk=round(disk.percent,1), disk_used=disk.used, disk_total=disk.total,
                uptime_seconds=max(0,int(time.time()-psutil.boot_time())))


def traffic_state(path=None):
    with LOCK:
        hotspot=read_hotspot(path)
        history,events=monitor_state(hotspot)
    hotspot.pop("samples",None)
    return dict(hotspot=hotspot,history=history,events=events)


def console_state(path=None):
    traffic=traffic_state(path)
    hotspot,history,events=traffic["hotspot"],traffic["history"],traffic["events"]
    from backend.security_control import state as security_state
    security=security_state()
    combined=sorted([*events,*security.get("events",[])],key=lambda e:e.get("time",""),reverse=True)[:200]
    return dict(hotspot=hotspot, history=history, events=combined, system=system_summary(),
                security=security, enforcement=dict(connected=security["ready"]),
                detection=dict(connected=security["capture_ready"]))
