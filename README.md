# Sentinel Firewall

**Real-time network monitoring and IPv4 firewall management for Windows mobile hotspots using Ubuntu WSL 2.**

Sentinel turns a Windows laptop into a locally managed hotspot security gateway. It combines live traffic visualization, device discovery, configurable forwarding rules and heuristic security alerts in one web-based administration console.

> Development preview for authorized home and laboratory networks. Sentinel is not a replacement for a production firewall or enterprise intrusion detection system.

![Sentinel Firewall overview with live network traffic and observed devices](docs/screenshots/dashboard.png)

[Features](#features) · [Architecture](#system-architecture) · [Screenshots](#screenshots) · [Installation](#installation) · [Testing](#testing) · [Limitations](#limitations-and-privacy)

## Features

| Module | Capabilities |
| --- | --- |
| **Overview** | Live upload/download rates, animated rolling 60-second charts, observed clients, firewall status and WSL system health. |
| **Devices** | IPv4 and MAC observations, best-effort DHCP/reverse-DNS hostnames, browser-local device nicknames, per-client throughput and block/unblock controls. |
| **Firewall** | Device and IPv4 rules, TCP/UDP port rules, exact-hostname blocking through resolved public IPv4 addresses, rule removal. |
| **Monitoring** | Traffic history with 0.5-second sampling, packet and byte counters, recent visible DNS/TLS hostname observations and domain-blocking controls. |
| **Activity log** | Recent session operational events, filtering and JSON export. |
| **Security intelligence** | Heuristic port-scan, SYN-burst and connection-rate alerts; optional temporary automatic blocking for supported alerts. |
| **Settings** | Dark/light themes, independent panel refresh preferences, detection thresholds and response duration. |
| **Administration** | Local administrator login, CSRF checks and HMAC-signed policy requests. |

The charts animate between measured samples instead of inventing intermediate traffic measurements. Device nicknames are stored in the browser; they do not change firewall targets.

## System architecture

![Sentinel system architecture showing the Windows gateway, traffic and security agents, shared runtime and Ubuntu WSL console](docs/screenshots/architecture.png)

Windows is the actual internet-sharing gateway. The Ubuntu WSL 2 backend provides the administration console and does not forward hotspot clients' packets.

1. **Windows Mobile Hotspot / Internet Connection Sharing:** forwards client traffic through the Windows host.
2. **Traffic agent:** observes traffic using Scapy/Npcap and publishes measured per-client counters, traffic rates and device name hints.
3. **Security agent:** observes network metadata, evaluates heuristic detection signals and applies scoped WinDivert IPv4 forwarding filters.
4. **Shared local runtime:** exchanges telemetry and HMAC-signed policy requests between Windows and WSL. Keep this folder outside the repository and protect its contents.
5. **Flask console:** serves the authenticated dashboard and API on `127.0.0.1:5000`, reads state and submits validated policy requests.

| Runtime file | Purpose |
| --- | --- |
| `hotspot.json` | Traffic telemetry and measured history |
| `security.json` | Security agent status, observations and rules |
| `policy-request.json` | Signed policy requests |
| `security.key` | Private signing key (never commit or share) |

## Screenshots

### Device inventory and firewall management

| Devices | Firewall |
| --- | --- |
| ![Device inventory with hostnames and access controls](docs/screenshots/devices.png) | ![IPv4, port and domain firewall controls](docs/screenshots/firewall.png) |

### Traffic monitoring and security intelligence

| Monitoring | Security intelligence |
| --- | --- |
| ![Traffic graph and domain activity](docs/screenshots/monitoring.png) | ![Heuristic detection signals and security events](docs/screenshots/security-intelligence.png) |

### Administration and activity

| Activity log | Settings |
| --- | --- |
| ![Operational event history](docs/screenshots/activity-logs.png) | ![Display and detection settings](docs/screenshots/settings.png) |

<details>
<summary>Administrator login</summary>

![Sentinel Firewall login page](docs/screenshots/login.png)

</details>

## Technology stack

| Layer | Technologies |
| --- | --- |
| Host and gateway | Windows 11, Mobile Hotspot, Internet Connection Sharing |
| Packet observation | Python, Scapy, Npcap |
| Packet enforcement | PyDivert, WinDivert (NETWORK_FORWARD) |
| Backend | Ubuntu WSL 2, Python, Flask, psutil |
| Frontend | HTML, CSS, JavaScript, Canvas traffic charts |
| Local integration | JSON telemetry, HMAC-signed policy requests |
| Testing | Python unittest |

## Repository structure

```text
Sentinel-Firewall/
├── app_wsl.py                  # Supported Windows/WSL console entry point
├── app.py                      # Original native-Linux entry point (legacy)
├── backend/                    # Console, bridge, policy and legacy modules
│   ├── wsl_console.py
│   ├── windows_bridge.py
│   └── security_control.py
├── windows_agent/
│   ├── agent.py                # Traffic capture and device observations
│   └── security_agent.py       # Enforcement and detection
├── sentinel_policy.py         # Policy validation and signing helpers
├── create_admin.py            # Local administrator setup
├── static/                    # CSS, JavaScript and frontend assets
├── templates/                 # Login, WSL console and legacy templates
├── config/                    # Local configuration (private state excluded)
├── docs/
│   ├── SOURCE_LAYOUT.md
│   └── screenshots/
├── tests/                     # Automated tests
├── requirements-wsl.txt
├── requirements-security-windows.txt
└── requirements.txt           # Legacy dependencies
```

The original native-Linux source is preserved for reference. For the Windows hotspot architecture shown above, use `app_wsl.py` with both Windows agents. Native-Linux compatibility is not established by the Windows/WSL tests.

## Installation

### Prerequisites

- Windows 11 with a functioning Mobile Hotspot and internet connection.
- Windows Python 3 and [Npcap](https://npcap.com/) installed.
- Ubuntu running under WSL 2, with Python 3 and venv.
- Git and permission to monitor the selected network.
- Administrator PowerShell access for Windows packet capture and enforcement.

The project owner has tested the Windows/WSL setup with Ubuntu 26.04 and Windows Python 3.14. Other environments may require additional setup.

The example paths below use `D:\Projects\Sentinel-Firewall`. Adjust all corresponding Windows and WSL paths if you choose a different location.

### 1. Clone and prepare the WSL backend

In **Ubuntu WSL**, as a regular user:

```bash
cd /mnt/d/Projects
git clone https://github.com/motatisharath/Sentinel-Firewall.git
cd Sentinel-Firewall

python3 -m venv ~/.venvs/sentinel
source ~/.venvs/sentinel/bin/activate
python -m pip install -r requirements-wsl.txt
python create_admin.py
```

If the repository is already cloned, use the existing checkout instead. Create the local administrator only when setting up credentials. If venv is not available, install the Ubuntu `python3-venv` package. Never commit generated credentials.

### 2. Start the Windows traffic agent

Enable **Windows Settings → Network & internet → Mobile hotspot**. Connect an authorized test device to that hotspot.

Open **Windows PowerShell as Administrator**:

```powershell
cd "D:\Projects\Sentinel-Firewall"

py -3 -m venv "$env:LOCALAPPDATA\Sentinel\venv"
& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" -m pip install -r requirements-security-windows.txt

& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" .\windows_agent\agent.py --output "D:\Projects\sentinel-runtime\hotspot.json"
```

The virtual environment and dependency installation are first-time setup steps. Leave the traffic agent running.

### 3. Start the Windows security agent

Open a **second Administrator PowerShell**:

```powershell
cd "D:\Projects\Sentinel-Firewall"

& "$env:LOCALAPPDATA\Sentinel\venv\Scripts\python.exe" .\windows_agent\security_agent.py --runtime "D:\Projects\sentinel-runtime"
```

Leave this agent running while using firewall controls.

### 4. Start the dashboard

In **Ubuntu WSL**, as a regular user:

```bash
cd /mnt/d/Projects/Sentinel-Firewall
source ~/.venvs/sentinel/bin/activate
export SENTINEL_HOTSPOT_STATE=/mnt/d/Projects/sentinel-runtime/hotspot.json
python app_wsl.py
```

Open **[http://127.0.0.1:5000](http://127.0.0.1:5000)** in your Windows browser and sign in with the administrator credentials created earlier.

Keep both Windows agents and the WSL dashboard running. All three processes are needed for the full live experience.

### Troubleshooting

| Problem | What to check |
| --- | --- |
| No unique active hotspot adapter | Enable the hotspot before starting the agents. Identify its actual interface index and pass `--interface-index` if discovery is ambiguous. |
| Flask module not found | Activate the WSL Python virtual environment and install `requirements-wsl.txt`. Run Flask without sudo. |
| Agent offline or stale | Check the Windows agents, hotspot connection and shared runtime path. |
| Device name unavailable | Some devices do not advertise a hostname. Reconnect an authorized device or use the Rename control. |
| No domain observations | Generate ordinary traffic from an authorized client. Encrypted DNS or hidden TLS hostnames may not be observable. |
| Firewall rule appears ineffective | Check agent status, rule state and the IPv4/domain limitations below. |

To identify the correct hotspot adapter, use Administrator PowerShell:

```powershell
Get-NetAdapter | Format-Table ifIndex, Name, InterfaceDescription, Status -AutoSize
Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceIndex, InterfaceAlias, IPAddress -AutoSize
```

Use the actual hotspot interface index, not a guessed index.

## Testing

In Ubuntu WSL, from the repository root:

```bash
source ~/.venvs/sentinel/bin/activate
python -m unittest discover -s tests -p 'test_*.py' -v
```

The automated Windows/WSL suites cover policy validation, security logic and live telemetry/name handling. Windows driver behavior requires testing on the target host.

Suggested manual checks on an authorized test network:

- Confirm that the agent is live and both traffic charts respond to normal client traffic.
- Verify device discovery, name hints and nickname fallback.
- Block and unblock a test client's IPv4 address; verify connectivity returns.
- Test a chosen port and exact hostname rule separately, then remove each rule.
- Check domain observations, activity export and settings.
- Leave automatic blocking disabled unless intentionally testing it.

The project owner has demonstrated live capture, client block/unblock, half-second chart sampling and DHCP hostname discovery. Other rule types and detection behavior should be checked on the target network before deployment.

## Limitations and privacy

- **IPv4 scope:** enforcement applies to forwarded IPv4 traffic, not the Windows host's own internet connection or IPv6.
- **Domain rules:** block public IPv4 addresses resolved for an exact hostname; this is not URL, wildcard or content filtering. Shared addresses can affect unrelated services, and changing addresses or IPv6 can bypass rules.
- **Domain visibility:** DNS queries and visible TLS hostnames are observations, not proof of a successful connection or exact per-domain bandwidth. Encrypted DNS, ECH, QUIC and fragmented TLS may hide names.
- **Device identity:** DHCP and reverse DNS names are unverified hints. Randomized MAC addresses and reassigned IP addresses can affect identification.
- **Detection:** alerts are heuristics, may produce false positives and are not confirmed attacks. Temporary automatic blocking is opt-in.
- **Persistence:** capture totals and bounded histories/events are session-local. Security agent restart releases its rules; the activity log is not a durable incident record.
- **Local trust:** keep the Flask console local-only and protect the shared runtime folder. Do not publish credentials, signing keys, live captures, private runtime state or virtual environments.
- **Recovery:** remove rules in the dashboard. If the console is unavailable, stopping the Windows security agent releases its temporary WinDivert handles.

Monitor only networks and devices you are authorized to manage.

## Credits

Originally developed by **Team 2 AIE-B**. Windows/WSL modernization maintained by **Motati Sharath**.
