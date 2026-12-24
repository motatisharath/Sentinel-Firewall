# Sentinel Firewall

A local network-monitoring and IPv4 forwarding firewall dashboard for Windows mobile hotspots, with a Flask interface running on Ubuntu WSL 2. Originally a Linux gateway project; this source release targets the Windows + WSL architecture.

> Development preview for controlled, authorized home/lab networks. Not a replacement for a production firewall or an enterprise IDS.

## Features

- Live upload/download rates, traffic history and per-client counters.
- Observed IPv4 clients and cached Windows neighbor MAC addresses.
- Per-client device blocking, IP rules, TCP/UDP port rules, and best-effort hostname-to-IPv4 rules.
- Domain activity: recent visible DNS questions and TLS ClientHello SNI, client IP, destination, counts and last observation.
- Protocol and destination observations, bounded session events and JSON export.
- Heuristic port scan, SYN burst and connection-rate alerts; opt-in temporary automatic response.
- Local administrator authentication, CSRF checks and signed policy requests.
- Responsive dashboard with dark and light themes.

## Architecture

Windows Wi-Fi internet → Windows Mobile Hotspot → client devices.

Two Windows administrator processes use Npcap to observe hotspot traffic; the security agent manages scoped WinDivert drop filters on the IPv4 forwarding layer. They exchange JSON state and signed policy messages with the unprivileged Flask console in WSL through a shared local folder. The Flask console binds to 127.0.0.1:5000. Windows, not WSL, is the actual network gateway.

## Prerequisites

Windows 11 with working Mobile Hotspot, Npcap installed, Windows Python with Scapy/PyDivert, and Ubuntu WSL 2 with Python 3 and venv. Tested manually by the project owner with Ubuntu WSL 26.04 and Windows Python 3.14 for capture and client block/unblock. Do not use the app on traffic you are not authorized to monitor.

## Installation

Clone or extract this repository into a Windows drive folder accessible by WSL. Example paths below use `D:\Projects\Sentinel-Firewall`. Adjust paths to your setup. Keep the runtime directory outside the repository.

### Ubuntu WSL (regular user)

```bash
cd /mnt/d/Projects/Sentinel-Firewall
python3 -m venv ~/.venvs/sentinel
source ~/.venvs/sentinel/bin/activate
python -m pip install -r requirements-wsl.txt
python create_admin.py
```

Set up an administrator password when prompted. Never commit the generated config.

### Windows PowerShell (Administrator)

Turn on Windows Mobile Hotspot. Install Npcap if needed; get it from https://npcap.com/ .
Run each command separately in an Administrator PowerShell:

```powershell
cd "D:\Projects\Sentinel-Firewall"
py -3 -m venv "$env:LOCALAPPDATA\Sentinel\venv"
& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" -m pip install -r requirements-security-windows.txt
& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" .\windows_agent\agent.py --output "D:\Projects\sentinel-runtime\hotspot.json"
```

Open a second Administrator PowerShell and run:

```powershell
cd "D:\Projects\Sentinel-Firewall"
& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" .\windows_agent\security_agent.py --runtime "D:\Projects\sentinel-runtime"
```

### Ubuntu WSL (regular user)

```bash
cd /mnt/d/Projects/Sentinel-Firewall
source ~/.venvs/sentinel/bin/activate
export SENTINEL_HOTSPOT_STATE=/mnt/d/Projects/sentinel-runtime/hotspot.json
python app_wsl.py
```

Browse http://127.0.0.1:5000 on the laptop. Keep both Windows terminal processes running.

## Tests

Run in Ubuntu WSL from the repository root:

```bash
source ~/.venvs/sentinel/bin/activate
python -m unittest discover -s tests -p test_sentinel_security.py -v
```

Manual tests: verify live rates, add/remove a block for an authorized test phone, verify restoration, test an explicit test hostname and remove the rule, check activity/monitoring/settings. No attack generation is needed. Automatic blocking defaults to off.

## Boundaries and privacy

- Only forwarded IPv4 traffic is filtered; not the host firewall or IPv6.
- Domain rules block resolved public IPv4 addresses, not URLs or wildcard hostnames. Shared infrastructure can cause collateral blocking. Changing IPs, subdomains and IPv6 may bypass rules.
- DNS queries alone do not prove a connection. TLS SNI can expose visible connection attempts. Encrypted DNS, ECH, QUIC and fragmented TLS may be missed. The app does not assign exact byte counts to domains.
- Alerts are heuristic, may have false positives, and are not confirmed attacks. Rules and logs are session-local; restarting security agent clears its policy.
- The shared runtime directory contains private network metadata and a per-session key. Trust local processes with write access; do not expose the app or folder publicly. Do not commit runtime, captures, credentials, backups or virtual environments.
- Clear all blocks from the dashboard; if it becomes unavailable, stop the Windows security agent to release its temporary WinDivert handles.

This repository contains both the modern Windows/WSL version and the original native-Ubuntu source. See [source layout and compatibility notes](docs/SOURCE_LAYOUT.md). Local runtime data and credentials are excluded.
