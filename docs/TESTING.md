# Sentinel Firewall – Manual testing checklist

Use a Windows mobile hotspot and a test device you own or have permission to monitor. Keep the Windows traffic agent, security agent and WSL dashboard running.

| Check | Expected result |
| --- | --- |
| Administrator login | Valid credentials open the dashboard. |
| Live traffic | Upload and download rates respond to client activity. |
| Device discovery | Client IPv4 address appears; hostname is shown when available. |
| Device access | A temporary test-device block can be added and removed. |
| Monitoring | Visible DNS/TLS hostname observations appear when available. |
| Activity log | Operational events are visible and can be exported. |
| Display settings | Theme and refresh preferences can be changed. |

## Record a test

- Date:
- Windows / WSL version:
- Feature tested:
- Result (pass / fail / not tested):
- Notes:

Remove temporary test rules when finished. Do not include passwords, signing keys, real MAC addresses or private browsing data in reports. Domain filtering is best effort and applies to forwarded IPv4 traffic only.

This checklist describes expected behavior, not completed test results.
