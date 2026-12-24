"""
Sentinel Firewall
Device Discovery Module
"""

import os
import re
import socket
import subprocess
import time


class DeviceScanner:

    def __init__(self):

        self.devices = []

        self.hostname_cache = {}

        self.last_scan = 0

        self.scan_interval = 10

        self.lan_interface = "enp2s0"  

        # NetworkManager shared-mode dnsmasq leases
        self.lease_files = [
            "/var/lib/NetworkManager/dnsmasq-enp2s0.leases",
            "/var/lib/misc/dnsmasq.leases",
            "/var/lib/dnsmasq/dnsmasq.leases"
        ]


    # ======================================================
    # DHCP HOSTNAME DISCOVERY
    # ======================================================

    def get_dhcp_hostnames(self):

        hostnames = {}

        for lease_file in self.lease_files:

            if not os.path.exists(lease_file):
                continue

            try:

                with open(
                    lease_file,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as file:

                    for line in file:

                        parts = line.strip().split()

                        # Standard dnsmasq lease:
                        # expiry MAC IP hostname client-id

                        if len(parts) < 4:
                            continue

                        ip = parts[2]

                        hostname = parts[3]

                        # Ignore invalid / empty hostname
                        if (
                            not re.match(
                                r"^\d+\.\d+\.\d+\.\d+$",
                                ip
                            )
                        ):
                            continue

                        if (
                            not hostname
                            or hostname == "*"
                            or hostname.lower() == "unknown"
                        ):
                            continue

                        hostnames[ip] = hostname

                # We found the active lease file
                if hostnames:

                    return hostnames

            except Exception as e:

                print(
                    "[Sentinel] DHCP hostname error:",
                    e
                )

        return hostnames


    # ======================================================
    # REVERSE DNS HOSTNAME
    # ======================================================

    def get_reverse_hostname(self, ip):

        try:

            hostname = socket.gethostbyaddr(ip)[0]

            hostname = str(
                hostname
            ).strip()

            if (
                hostname
                and hostname != ip
            ):

                return hostname

        except Exception:

            pass

        return None


    # ======================================================
    # GET DEVICE HOSTNAME
    # ======================================================

    def get_device_hostname(
        self,
        ip,
        dhcp_hostnames
    ):

        # --------------------------------------------------
        # 1. DHCP hostname
        # --------------------------------------------------

        dhcp_name = dhcp_hostnames.get(
            ip
        )

        if dhcp_name:

            self.hostname_cache[ip] = (
                dhcp_name
            )

            return dhcp_name


        # --------------------------------------------------
        # 2. Existing valid cache
        # --------------------------------------------------

        cached = self.hostname_cache.get(
            ip
        )

        if (
            cached
            and cached != ip
            and cached != "Unknown Device"
        ):

            return cached


        # --------------------------------------------------
        # 3. Reverse DNS
        # --------------------------------------------------

        reverse_name = (
            self.get_reverse_hostname(
                ip
            )
        )

        if reverse_name:

            self.hostname_cache[ip] = (
                reverse_name
            )

            return reverse_name


        # --------------------------------------------------
        # 4. Safe fallback
        # --------------------------------------------------

        self.hostname_cache[ip] = (
            "Unknown Device"
        )

        return "Unknown Device"


    # ======================================================
    # SCAN DEVICES
    # ======================================================

    def scan_devices(self):

        now = time.time()

        if (
            now - self.last_scan
            <
            self.scan_interval
        ):

            return self.devices


        devices = []

        try:

            # ------------------------------------------------
            # Get DHCP hostnames
            # ------------------------------------------------

            dhcp_hostnames = (
                self.get_dhcp_hostnames()
            )


            # ------------------------------------------------
            # Get neighbour table
            # ------------------------------------------------

            result = subprocess.run(

                ["ip", "neigh", "show", "dev", self.lan_interface],

                capture_output=True,

                text=True,

                timeout=3

            )


            for line in result.stdout.splitlines():

                ip_match = re.search(
                    r"(\d+\.\d+\.\d+\.\d+)",
                    line
                )


                mac_match = re.search(
                    r"lladdr\s([0-9a-f:]{17})",
                    line,
                    re.IGNORECASE
                )


                if not ip_match:

                    continue


                ip = ip_match.group(1)


                mac = (

                    mac_match.group(1)

                    if mac_match

                    else "Unknown"

                )


                parts = line.split()


                state = (

                    parts[-1]

                    if parts

                    else "UNKNOWN"

                )


                # ------------------------------------------------
                # Device hostname
                # ------------------------------------------------

                hostname = (
                    self.get_device_hostname(
                        ip,
                        dhcp_hostnames
                    )
                )


                devices.append({

                    "hostname":
                        hostname,

                    "ip":
                        ip,

                    "mac":
                        mac,

                    "state":
                        state,

                    "blocked":
                        False

                })


            self.devices = devices

            self.last_scan = now


        except Exception as e:

            print(
                "[Sentinel] Device Scan Error:",
                e
            )


        return self.devices


    # ======================================================
    # DEVICE COUNT
    # ======================================================

    def get_device_count(self):

        return len(
            self.devices
        )


    # ======================================================
    # ONLINE COUNT
    # ======================================================

    def get_online_count(self):

        return sum(

            1

            for device in self.devices

            if device["state"] in [

                "REACHABLE",

                "STALE",

                "DELAY",

                "PROBE"

            ]

        )


    # ======================================================
    # SUMMARY
    # ======================================================

    def get_summary(self):

        self.scan_devices()

        return {

            "total":
                self.get_device_count(),

            "online":
                self.get_online_count(),

            "blocked":
                0,

            "devices":
                self.devices

        }


# ==========================================================
# GLOBAL DEVICE SCANNER
# ==========================================================

device_scanner = DeviceScanner()