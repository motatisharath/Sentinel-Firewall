"""
Sentinel Firewall
Network Monitoring Module
"""

import psutil
import socket
import time


class NetworkMonitor:

    def __init__(self):
        self.previous = self._get_interface_counters()
        self.previous_time = time.monotonic()

    # ==========================================================
    # Get counters from real network interfaces
    # Excludes loopback and inactive interfaces
    # ==========================================================

    def _get_interface_counters(self):

        counters = psutil.net_io_counters(pernic=True)
        stats = psutil.net_if_stats()

        result = {}

        for interface, counter in counters.items():

            # Ignore loopback
            if interface == "lo":
                continue

            # Ignore interfaces that are currently down
            if interface in stats and not stats[interface].isup:
                continue

            result[interface] = counter

        return result

    # ==========================================================
    # Network statistics
    # ==========================================================

    def get_network_stats(self):

        current = self._get_interface_counters()
        current_time = time.monotonic()

        elapsed = current_time - self.previous_time

        # Prevent division problems
        if elapsed <= 0:
            elapsed = 1

        total_sent = 0
        total_received = 0
        total_packets_sent = 0
        total_packets_received = 0

        # Calculate traffic across active interfaces
        for interface, counter in current.items():

            old = self.previous.get(interface)

            if old is None:
                continue

            sent_delta = counter.bytes_sent - old.bytes_sent
            received_delta = counter.bytes_recv - old.bytes_recv

            packets_sent_delta = counter.packets_sent - old.packets_sent
            packets_received_delta = counter.packets_recv - old.packets_recv

            # Protect against counter resets
            if sent_delta >= 0:
                total_sent += sent_delta

            if received_delta >= 0:
                total_received += received_delta

            if packets_sent_delta >= 0:
                total_packets_sent += packets_sent_delta

            if packets_received_delta >= 0:
                total_packets_received += packets_received_delta

        upload_speed = total_sent / elapsed
        download_speed = total_received / elapsed

        # Save current state for next measurement
        self.previous = current
        self.previous_time = current_time

        return {
            "bytes_sent": total_sent,
            "bytes_received": total_received,

            "packets_sent": total_packets_sent,
            "packets_received": total_packets_received,

            # KB/s
            "upload_speed": round(upload_speed / 1024, 2),
            "download_speed": round(download_speed / 1024, 2),

            # Bytes/s for more accurate display if needed
            "upload_bytes_per_second": round(upload_speed, 2),
            "download_bytes_per_second": round(download_speed, 2)
        }

    # ==========================================================
    # Network interfaces
    # ==========================================================

    def get_interfaces(self):

        interfaces = []

        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()

        for interface in stats:

            ip = "N/A"

            if interface in addrs:

                for addr in addrs[interface]:

                    if addr.family == socket.AF_INET:

                        ip = addr.address
                        break

            interfaces.append({
                "name": interface,
                "ip": ip,
                "is_up": stats[interface].isup,
                "speed": stats[interface].speed
            })

        return interfaces

    # ==========================================================
    # Active TCP connections
    # ==========================================================

    def get_connections(self):

        connections = []

        try:

            for conn in psutil.net_connections(kind="inet"):

                local = ""
                remote = ""

                if conn.laddr:
                    local = f"{conn.laddr.ip}:{conn.laddr.port}"

                if conn.raddr:
                    remote = f"{conn.raddr.ip}:{conn.raddr.port}"

                connections.append({
                    "local": local,
                    "remote": remote,
                    "status": conn.status,
                    "pid": conn.pid
                })

        except PermissionError:
            pass

        return connections

    # ==========================================================
    # Complete network summary
    # ==========================================================

    def get_summary(self):

        return {
            "statistics": self.get_network_stats(),
            "interfaces": self.get_interfaces(),
            "connections": self.get_connections()
        }


network_monitor = NetworkMonitor()
