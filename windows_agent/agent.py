"""Sentinel passive IPv4 hotspot monitor (Windows, administrator, Npcap).
Use only on your own hotspot and authorized client devices.
"""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid


def discover(index=None):
    command = (
        "$a = @(Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and "
        "$_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*'}); "
        "$r = @(foreach ($n in $a) { Get-NetIPAddress -InterfaceIndex $n.ifIndex "
        "-AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object {$_.IPAddress -notlike '169.254.*' -and $_.AddressState -eq 'Preferred'} | "
        "Select-Object InterfaceIndex,IPAddress,PrefixLength }); "
        "ConvertTo-Json -InputObject $r -Compress"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, check=True, timeout=15,
    )
    rows = json.loads(result.stdout)
    candidates = [r for r in rows if index is None or r["InterfaceIndex"] == index]
    if len(candidates) != 1:
        raise RuntimeError("No unique active hotspot adapter found. Turn on hotspot or specify --interface-index.")
    return candidates[0]


class Traffic:
    def __init__(self, network, gateway):
        self.network = network
        self.gateway = gateway
        self.lock = threading.Lock()
        self.clients = {}

    def is_client(self, value):
        return value in self.network and value not in (
            self.gateway, self.network.network_address, self.network.broadcast_address
        ) and not value.is_multicast

    def record(self, source, destination, size):
        source, destination = ipaddress.IPv4Address(source), ipaddress.IPv4Address(destination)
        now = time.time()
        with self.lock:
            for ip, direction in ((source, "upload"), (destination, "download")):
                if not self.is_client(ip):
                    continue
                row = self.clients.setdefault(str(ip), dict(
                    ip=str(ip), upload_packets=0, download_packets=0,
                    upload_bytes=0, download_bytes=0, last_seen=now,
                ))
                row[direction + "_packets"] += 1
                row[direction + "_bytes"] += size
                row["last_seen"] = now

    def snapshot(self):
        with self.lock:
            return [dict(r) for r in self.clients.values()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--interface-index", type=int)
    parser.add_argument("--seconds", type=int, default=0, help="0 means run until Ctrl+C")
    args = parser.parse_args()
    if args.seconds < 0:
        parser.error("--seconds cannot be negative")
    from scapy.all import AsyncSniffer, IP, conf

    selected = discover(args.interface_index)
    index = selected["InterfaceIndex"]
    gateway = ipaddress.IPv4Address(selected["IPAddress"])
    network = ipaddress.IPv4Network(f"{gateway}/{selected['PrefixLength']}", strict=False)
    adapter = conf.ifaces.dev_from_index(index)
    if not any("Wi-Fi Direct Virtual Adapter" in str(value) for value in (
        adapter.name, getattr(adapter, "description", "")
    )):
        raise RuntimeError("Selected Scapy adapter does not match Wi-Fi Direct")
    traffic = Traffic(network, gateway)
    ready = threading.Event()
    session_id = str(uuid.uuid4())
    start = time.monotonic()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    previous = {}
    previous_time = start

    def process(packet):
        if IP in packet:
            layer = packet[IP]
            traffic.record(layer.src, layer.dst, int(layer.len or len(bytes(layer))))

    def publish(status):
        nonlocal previous, previous_time
        now = time.monotonic()
        delta = max(now - previous_time, 0.001)
        clients = traffic.snapshot()
        for row in clients:
            old = previous.get(row["ip"], {})
            for direction in ("upload", "download"):
                key = direction + "_bytes"
                row[direction + "_bytes_per_second"] = round(
                    max(0, row[key] - old.get(key, 0)) / delta, 2
                )
            row["recently_active"] = time.time() - row["last_seen"] <= 60
        payload = dict(
            schema_version=2, session_id=session_id, status=status,
            updated_at=datetime.now(timezone.utc).isoformat(),
            elapsed_seconds=round(now - start, 2),
            interface=adapter.name, interface_index=index,
            gateway=str(gateway), network=str(network), clients=clients,
        )
        tmp = args.output.with_suffix(args.output.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        for attempt in range(4):
            try:
                os.replace(tmp, args.output)
                break
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.05)
        previous = {r["ip"]: r for r in clients}
        previous_time = now
        print(f"{status}: {len(clients)} observed clients | "
              f"{sum(r['upload_packets']+r['download_packets'] for r in clients)} client packet observations",
              flush=True)

    print(f"Monitoring {adapter.name} | {network} | Gateway {gateway}", flush=True)
    sniffer = AsyncSniffer(iface=adapter, filter=f"ip and net {network}",
                           store=False, prn=process, started_callback=ready.set)
    sniffer.start()
    try:
        if not ready.wait(5):
            raise RuntimeError("Capture did not start")
        publish("running")
        while not args.seconds or time.monotonic() - start < args.seconds:
            time.sleep(2)
            if not sniffer.running:
                raise RuntimeError("Capture stopped unexpectedly")
            publish("running")
    except KeyboardInterrupt:
        pass
    except Exception:
        publish("error")
        raise
    finally:
        if sniffer.running:
            sniffer.stop()
    publish("complete")


if __name__ == "__main__":
    main()
