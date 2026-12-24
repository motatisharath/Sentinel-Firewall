"""
Sentinel Firewall
System Information Module
"""

import platform
import socket
import time

import flask
import psutil


class SystemMonitor:

    _hostname = socket.gethostname()

    _os = f"{platform.system()} {platform.release()}"

    _python_version = platform.python_version()

    _flask_version = flask.__version__

    _interfaces = [
        name
        for name in psutil.net_if_addrs().keys()
        if name != "lo"
    ]

    _internet_status = "Unknown"

    _last_internet_check = 0

    _internet_cache_time = 30

    @classmethod
    def check_internet(cls):

        now = time.time()

        if now - cls._last_internet_check < cls._internet_cache_time:

            return cls._internet_status

        try:

            socket.create_connection(
                ("1.1.1.1", 80),
                timeout=1
            ).close()

            cls._internet_status = "Online"

        except OSError:

            cls._internet_status = "Offline"

        cls._last_internet_check = now

        return cls._internet_status

    @staticmethod
    def get_system_info():

        boot_time = psutil.boot_time()

        uptime_seconds = int(time.time() - boot_time)

        days = uptime_seconds // 86400
        hours = (uptime_seconds % 86400) // 3600
        minutes = (uptime_seconds % 3600) // 60

        uptime = f"{days}d {hours}h {minutes}m"

        cpu = psutil.cpu_percent(interval=None)

        ram = psutil.virtual_memory()

        disk = psutil.disk_usage("/")

        return {

            "hostname": SystemMonitor._hostname,

            "os": SystemMonitor._os,

            "python_version": SystemMonitor._python_version,

            "flask_version": SystemMonitor._flask_version,

            "cpu": round(cpu, 1),

            "ram": round(ram.percent, 1),

            "ram_used": round(
                ram.used / (1024 ** 3),
                2
            ),

            "ram_total": round(
                ram.total / (1024 ** 3),
                2
            ),

            "disk": round(disk.percent, 1),

            "disk_used": round(
                disk.used / (1024 ** 3),
                2
            ),

            "disk_total": round(
                disk.total / (1024 ** 3),
                2
            ),

            "uptime": uptime,

            "internet": SystemMonitor.check_internet(),

            "interfaces": SystemMonitor._interfaces

        }