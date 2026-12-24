# Source layout

The repository preserves the full known original source tree and its modern
Windows + Ubuntu WSL implementation. These are two entry points, not two
services that should be run together.

## Current Windows/WSL version

Use `app_wsl.py` on Ubuntu WSL, and the two Windows processes
`windows_agent/agent.py` and `windows_agent/security_agent.py`. The active
WSL backend is `backend/wsl_console.py`, `backend/security_control.py`,
`backend/windows_bridge.py` and `sentinel_policy.py`. The live interface
uses `templates/wsl_console.html`, `templates/login.html` and their assets.
Follow the main README for setup and requirements.

## Original native Ubuntu version

The original `app.py`, backend modules, HTML templates, static assets,
requirements.txt and original detector test scripts have been retained rather
than discarded. They document the previous native-Linux gateway architecture
(iptables, Linux interfaces, and the earlier cloud tunnel/physical network
assumptions). These files are not the Windows enforcement implementation.
Do not start the original app on WSL expecting it to control the Windows
hotspot. Its legacy runtime has not been revalidated on the new platform.
Use the targeted unittest command in the main README to test the modern app;
the old standalone tests are retained for reference.

## Excluded local material

Admin config, passwords/keys, local rules/settings, database contents,
packet captures, network telemetry, caches, backup directories, installers
and virtual environments are excluded. Empty source folders are represented
by .gitkeep files; they had no source files in the original uploaded project.
