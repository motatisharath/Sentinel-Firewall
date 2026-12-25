"""Sentinel passive IPv4 hotspot monitor (Windows, administrator, Npcap).
Use only on your own hotspot and authorized client devices.
"""
import argparse
from collections import deque
import re
import socket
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


def clean_name(value):
    if isinstance(value, bytes):
        value=value.decode("utf-8",errors="replace")
    if not isinstance(value,str):return None
    value="".join(c for c in value.strip().rstrip(".") if c.isprintable()).strip()[:80]
    return value or None


def clean_mac(value):
    if not isinstance(value,str):return None
    value=value.replace("-",":").lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",value):return None
    if value=="00:00:00:00:00:00" or int(value[:2],16)&1:return None
    return value


class Traffic:
    def __init__(self, network, gateway):
        self.network = network
        self.gateway = gateway
        self.lock = threading.Lock()
        self.clients = {}
        self.dhcp_names = {}
        self.ptr_names = {}

    def is_client(self, value):
        return value in self.network and value not in (
            self.gateway, self.network.network_address, self.network.broadcast_address
        ) and not value.is_multicast

    def record(self, source, destination, size, source_mac=None, destination_mac=None):
        source, destination = ipaddress.IPv4Address(source), ipaddress.IPv4Address(destination)
        now = time.time()
        with self.lock:
            for ip, direction, mac in ((source, "upload", source_mac), (destination, "download", destination_mac)):
                if not self.is_client(ip):
                    continue
                row = self.clients.setdefault(str(ip), dict(
                    ip=str(ip), upload_packets=0, download_packets=0,
                    upload_bytes=0, download_bytes=0, last_seen=now,
                ))
                row[direction + "_packets"] += 1
                row[direction + "_bytes"] += size
                row["last_seen"] = now
                mac=clean_mac(mac)
                if mac:row["mac"]=mac

    def remember_dhcp(self, mac, name):
        mac,name=clean_mac(mac),clean_name(name)
        if mac and name:
            with self.lock:
                if mac in self.dhcp_names or len(self.dhcp_names)<512:
                    self.dhcp_names[mac]=name

    def remember_ptr(self, ip, mac, name):
        name=clean_name(name)
        if not name or name==ip:return
        with self.lock:
            if ip in self.clients and self.clients[ip].get("mac")==mac:
                self.ptr_names[(ip,mac)]=name

    def snapshot(self):
        with self.lock:
            rows=[]
            for r in self.clients.values():
                mac=r.get("mac")
                dhcp=self.dhcp_names.get(mac)
                ptr=self.ptr_names.get((r["ip"],mac))
                rows.append(dict(r,hostname=dhcp or ptr,
                                 hostname_source="DHCP" if dhcp else "Reverse DNS" if ptr else None))
            return rows


def lookup_names(traffic, stopped):
    """Best-effort reverse DNS only for observed clients, off the packet thread."""
    attempted={}
    while not stopped.is_set():
        rows=traffic.snapshot()
        current={(r["ip"],r.get("mac")) for r in rows}
        attempted={key:stamp for key,stamp in attempted.items() if key in current}
        for row in rows:
            if stopped.is_set():return
            key=(row["ip"],row.get("mac"))
            if row.get("hostname") or time.time()-attempted.get(key,0)<120:continue
            attempted[key]=time.time()
            try:traffic.remember_ptr(*key,socket.gethostbyaddr(row["ip"])[0])
            except OSError:pass
        stopped.wait(10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--interface-index", type=int)
    parser.add_argument("--seconds", type=int, default=0, help="0 means run until Ctrl+C")
    parser.add_argument("--interval",type=float,default=0.5,help="Telemetry sample interval in seconds (0.25–5)")
    args = parser.parse_args()
    if args.seconds < 0:
        parser.error("--seconds cannot be negative")
    if not 0.25<=args.interval<=5:parser.error("--interval must be 0.25–5 seconds")
    from scapy.all import AsyncSniffer, IP, Ether, BOOTP, DHCP, conf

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
    history=deque(maxlen=180)
    stopped=threading.Event()
    last_print=0

    def process(packet):
        if IP in packet:
            layer = packet[IP]
            ether=packet[Ether] if Ether in packet else None
            traffic.record(layer.src, layer.dst, int(layer.len or len(bytes(layer))),
                           ether.src if ether else None,ether.dst if ether else None)
        if DHCP in packet and BOOTP in packet and packet[BOOTP].op==1:
            boot=packet[BOOTP]
            if int(boot.hlen)!=6:return
            mac=bytes(boot.chaddr)[:6].hex(":")
            for opt in packet[DHCP].options:
                if isinstance(opt,tuple) and len(opt)>=2 and opt[0]=="hostname":
                    traffic.remember_dhcp(mac,opt[1]);break

    def publish(status):
        nonlocal previous, previous_time, last_print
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
        stamp=datetime.now(timezone.utc).isoformat()
        if status=="running":
            history.append(dict(time=stamp,download=sum(r["download_bytes_per_second"] for r in clients),upload=sum(r["upload_bytes_per_second"] for r in clients)))
        payload = dict(
            schema_version=2, session_id=session_id, status=status,
            updated_at=stamp,
            elapsed_seconds=round(now - start, 2),
            interface=adapter.name, interface_index=index,
            gateway=str(gateway), network=str(network), clients=clients, history=list(history), sample_interval=args.interval,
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
        if status!="running" or now-last_print>=2:
            print(f"{status}: {len(clients)} observed clients | "
                  f"{sum(r['upload_packets']+r['download_packets'] for r in clients)} client packet observations",flush=True)
            last_print=now

    print(f"Monitoring {adapter.name} | {network} | Gateway {gateway}", flush=True)
    sniffer = AsyncSniffer(iface=adapter, filter=f"ip and (net {network} or (udp and (port 67 or port 68)))",
                           store=False, prn=process, started_callback=ready.set)
    sniffer.start()
    try:
        if not ready.wait(5):
            raise RuntimeError("Capture did not start")
        threading.Thread(target=lookup_names,args=(traffic,stopped),daemon=True).start()
        publish("running")
        while not args.seconds or time.monotonic() - start < args.seconds:
            time.sleep(args.interval)
            if not sniffer.running:
                raise RuntimeError("Capture stopped unexpectedly")
            publish("running")
    except KeyboardInterrupt:
        pass
    except Exception:
        publish("error")
        raise
    finally:
        stopped.set()
        if sniffer.running:
            sniffer.stop()
    publish("complete")


if __name__ == "__main__":
    main()
