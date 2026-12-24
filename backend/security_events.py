"""
Sentinel Firewall
Security Event Manager

Stores recent attack-detection events so they can be
displayed by the dashboard and monitoring interface.
"""

import threading
import time
from collections import deque


class SecurityEventManager:

    # Maximum number of events kept in memory.
    MAX_EVENTS = 100

    def __init__(self):

        self.events = deque(
            maxlen=self.MAX_EVENTS
        )

        self.lock = threading.RLock()

    # ==========================================================
    # ADD SECURITY EVENT
    # ==========================================================

    def add_event(
        self,
        attack_type,
        source_ip,
        destination_ip=None,
        destination_port=None,
        action="DETECTED",
        duration=None
    ):

        event = {

            "id": time.time_ns(),

            "timestamp": time.strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "epoch": time.time(),

            "type": attack_type,

            "source_ip": source_ip,

            "destination_ip": destination_ip,

            "destination_port":
                destination_port,

            "action": action,

            "duration": duration

        }

        with self.lock:

            self.events.appendleft(
                event
            )

        print(
            "[Sentinel SECURITY EVENT] "
            f"{attack_type} | "
            f"Source: {source_ip} | "
            f"Action: {action}"
        )

        return event

    # ==========================================================
    # GET RECENT EVENTS
    # ==========================================================

    def get_events(self, limit=50):

        with self.lock:

            events = list(
                self.events
            )

        return events[:limit]

    # ==========================================================
    # GET ACTIVE EVENTS
    # ==========================================================

    def get_active_events(self):

        now = time.time()

        active = []

        with self.lock:

            for event in self.events:

                duration = event.get(
                    "duration"
                )

                if (
                    event.get("action")
                    == "TEMPORARILY_BLOCKED"
                    and duration
                ):

                    if (
                        now
                        <
                        event["epoch"]
                        + duration
                    ):

                        active.append(
                            event
                        )

        return active

    # ==========================================================
    # GET SUMMARY
    # ==========================================================

    def summary(self):

        with self.lock:

            total = len(
                self.events
            )

            active = len(
                self.get_active_events()
            )

            attack_types = {}

            for event in self.events:

                attack_type = event.get(
                    "type",
                    "UNKNOWN"
                )

                attack_types[
                    attack_type
                ] = (
                    attack_types.get(
                        attack_type,
                        0
                    )
                    + 1
                )

        return {

            "total_events": total,

            "active_events": active,

            "attack_types":
                attack_types,

            "status":
                "THREAT"
                if active > 0
                else "NORMAL"

        }


# ==========================================================
# GLOBAL SECURITY EVENT MANAGER
# ==========================================================

security_events = SecurityEventManager()
