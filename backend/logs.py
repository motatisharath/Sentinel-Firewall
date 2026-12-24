"""
Sentinel Firewall
Logging Module
"""

import os
from datetime import datetime


class LogManager:

    def __init__(self):

        self.log_directory = "logs"

        self.log_file = os.path.join(
            self.log_directory,
            "sentinel.log"
        )

        os.makedirs(
            self.log_directory,
            exist_ok=True
        )

        if not os.path.exists(self.log_file):

            open(
                self.log_file,
                "a",
                encoding="utf-8"
            ).close()


    # ======================================================
    # WRITE LOG
    # ======================================================

    def write(self, level, message):

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        line = (
            f"[{timestamp}] "
            f"[{level}] "
            f"{message}\n"
        )

        with open(
            self.log_file,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(line)


    # ======================================================
    # LOG LEVELS
    # ======================================================

    def info(self, message):

        self.write(
            "INFO",
            message
        )


    def warning(self, message):

        self.write(
            "WARNING",
            message
        )


    def error(self, message):

        self.write(
            "ERROR",
            message
        )


    def firewall(self, message):

        self.write(
            "FIREWALL",
            message
        )


    def network(self, message):

        self.write(
            "NETWORK",
            message
        )


    def device(self, message):

        self.write(
            "DEVICE",
            message
        )


    # ======================================================
    # READ LOGS
    # ======================================================

    def get_logs(self, limit=100):

        if not os.path.exists(self.log_file):

            return []


        try:

            with open(
                self.log_file,
                "r",
                encoding="utf-8"
            ) as file:

                lines = file.readlines()


        except OSError:

            return []


        cleaned = [

            line.strip()

            for line in lines

            if line.strip()

        ]


        if limit is None:

            return cleaned


        try:

            limit = int(limit)

        except (
            TypeError,
            ValueError
        ):

            limit = 100


        if limit <= 0:

            return []


        return cleaned[-limit:]


    # ======================================================
    # CLEAR LOGS
    # ======================================================

    def clear(self):

        try:

            with open(
                self.log_file,
                "w",
                encoding="utf-8"
            ) as file:

                file.truncate(0)


            return {

                "success": True,

                "message":
                    "Logs cleared successfully."

            }


        except OSError as error:

            return {

                "success": False,

                "message":
                    f"Unable to clear logs: {error}"

            }


    # ======================================================
    # STATISTICS
    # ======================================================

    def statistics(self):

        logs = self.get_logs(
            10000
        )


        stats = {

            "total": len(logs),

            "info": 0,

            "warning": 0,

            "error": 0,

            "firewall": 0,

            "network": 0,

            "device": 0

        }


        for line in logs:

            if "[INFO]" in line:

                stats["info"] += 1


            elif "[WARNING]" in line:

                stats["warning"] += 1


            elif "[ERROR]" in line:

                stats["error"] += 1


            elif "[FIREWALL]" in line:

                stats["firewall"] += 1


            elif "[NETWORK]" in line:

                stats["network"] += 1


            elif "[DEVICE]" in line:

                stats["device"] += 1


        return stats


# ==========================================================
# GLOBAL LOGGER
# ==========================================================

logger = LogManager()


# ==========================================================
# INITIAL STARTUP LOG
# ==========================================================

logger.info(
    "Sentinel Firewall Started"
)