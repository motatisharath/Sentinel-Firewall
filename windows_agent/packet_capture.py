"""Sentinel Windows capture probe: counts IPv4 packets for an authorized client.

No packet contents, destinations, or credentials are persisted.
Run on Windows with Npcap and Scapy installed, as administrator.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import threading
import time
from datetime import datetime, timezone


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--interface-index", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("--seconds must be positive")

    from scapy.all import AsyncSniffer, IP, conf

    adapter = conf.ifaces.dev_from_index(args.interface_index)
    if not any("Wi-Fi Direct Virtual Adapter" in str(value) for value in (adapter.name, getattr(adapter, "description", ""))):
        parser.error("Selected interface is not a Wi-Fi Direct virtual adapter.")
    client = str(args.client)
    if client == adapter.ip:
        parser.error("Choose the client's address, not the hotspot gateway.")
    counts = dict(upload_packets=0, download_packets=0, upload_bytes=0, download_bytes=0)
    lock = threading.Lock()
    ready = threading.Event()
    start = time.monotonic()
    args.output.parent.mkdir(parents=True, exist_ok=True)

    def process(packet):
        if IP not in packet:
            return
        layer = packet[IP]
        direction = "upload" if layer.src == client else "download" if layer.dst == client else None
        if direction:
            with lock:
                counts[direction + "_packets"] += 1
                counts[direction + "_bytes"] += int(layer.len or len(bytes(layer)))

    def publish(status):
        with lock:
            snapshot = dict(counts)
        data = {
            "schema_version": 1,
            "status": status,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.monotonic() - start, 2),
            "interface": adapter.name,
            "interface_index": args.interface_index,
            "client_ip": client,
            **snapshot,
        }
        tmp = args.output.with_suffix(args.output.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, args.output)
        print(json.dumps(data), flush=True)

    sniffer = AsyncSniffer(
        iface=adapter, filter=f"ip and host {client}",
        store=False, prn=process, started_callback=ready.set,
    )
    sniffer.start()
    try:
        if not ready.wait(timeout=5):
            raise RuntimeError("Capture failed to start; check Npcap and adapter.")
        publish("running")
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline:
            time.sleep(min(2, max(0, deadline - time.monotonic())))
            if not sniffer.running:
                raise RuntimeError("Capture ended unexpectedly.")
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
