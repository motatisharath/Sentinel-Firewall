"""Read-only Windows hotspot telemetry bridge for Sentinel's WSL backend."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path

DEFAULT_PATH = "/mnt/d/Projects/sentinel-runtime/hotspot.json"


def read_summary(path=None):
    path = Path(path or os.environ.get("SENTINEL_HOTSPOT_STATE", DEFAULT_PATH))
    try:
        with path.open(encoding="utf-8") as f:
            data = json.load(f)
        if data["schema_version"] != 2 or data["status"] not in ("running", "complete", "error"):
            raise ValueError("Unsupported telemetry")
        updated = datetime.fromisoformat(data["updated_at"])
        age = (datetime.now(timezone.utc) - updated).total_seconds()
        network = ipaddress.IPv4Network(data["network"])
        gateway = ipaddress.IPv4Address(data["gateway"])
        if gateway not in network:
            raise ValueError("Gateway outside hotspot subnet")
        clients = data["clients"]
        totals = {}
        keys = ("upload_packets", "download_packets", "upload_bytes", "download_bytes",
                "upload_bytes_per_second", "download_bytes_per_second")
        for key in keys:
            values = [r[key] for r in clients]
            if any(not isinstance(v, (int, float)) or not 0 <= v < 1e18 for v in values):
                raise ValueError("Invalid counters")
            totals[key] = sum(values)
        for row in clients:
            if ipaddress.IPv4Address(row["ip"]) not in network:
                raise ValueError("Client outside hotspot")
        live = data["status"] == "running" and -5 <= age <= 10
        return dict(success=True, live=live, status=data["status"],
                    age_seconds=round(age, 2), gateway=str(gateway),
                    network=str(network), interface=data["interface"],
                    observed_clients=len(clients), clients=clients,
                    statistics=dict(
                        bytes_sent=totals["upload_bytes"], bytes_received=totals["download_bytes"],
                        packets_sent=totals["upload_packets"], packets_received=totals["download_packets"],
                        upload_speed=round(totals["upload_bytes_per_second"] / 1024, 2) if live else 0,
                        download_speed=round(totals["download_bytes_per_second"] / 1024, 2) if live else 0,
                    ))
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        return dict(success=False, live=False, status="unavailable", message=str(exc),
                    observed_clients=0, clients=[], statistics={})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path")
    args = parser.parse_args()
    print(json.dumps(read_summary(args.path), indent=2))
