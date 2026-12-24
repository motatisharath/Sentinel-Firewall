"""
Sentinel Firewall
Attack Detection Engine

Detects:
- Port scanning
- SYN flood-like behavior
- Excessive TCP connection attempts

Detected IPs are temporarily blocked through
the existing nftables FirewallManager.
"""

import time
import threading
from collections import defaultdict, deque

from backend.firewall import firewall
from backend.security_events import security_events


class AttackDetector:

    # ==========================================================
    # DETECTION SETTINGS
    # ==========================================================

    # Port scan:
    # Number of UNIQUE destination ports an IP can
    # contact within the time window.
    PORT_SCAN_WINDOW = 10
    PORT_SCAN_THRESHOLD = 12

    # SYN flood:
    # Number of SYN packets from one source within
    # the time window.
    SYN_WINDOW = 5
    SYN_THRESHOLD = 30

    # Connection-rate detection:
    # Number of TCP connection attempts from one IP
    # within the time window.
    CONNECTION_WINDOW = 10
    CONNECTION_THRESHOLD = 40

    # How long an automatically detected IP stays blocked.
    TEMP_BLOCK_DURATION = 60

    # Prevent repeatedly blocking the same IP.
    BLOCK_COOLDOWN = 120

    # ==========================================================
    # ADAPTIVE RESPONSE POLICY
    # ==========================================================

    ATTACK_BLOCK_DURATION = {
        "PORT_SCAN": 60,
        "SYN_FLOOD": 120,
        "EXCESSIVE_CONNECTION_RATE": 60,
    }

    

    DEFAULT_BLOCK_DURATION = 60

    # ==========================================================
    # REPEATED ATTACK ESCALATION
    # ==========================================================

    ESCALATION_LEVELS = {
        1: 1,
        2: 2,
        3: 5,
        4: 10,
    }

    MAX_ESCALATION_LEVEL = 4

    def __init__(self):

        self.attack_counts = {}

        # ------------------------------------------------------
        # Port scanning
        # ------------------------------------------------------

        self.port_events = defaultdict(deque)

        # ------------------------------------------------------
        # SYN packets
        # ------------------------------------------------------

        self.syn_events = defaultdict(deque)

        # ------------------------------------------------------
        # TCP connection attempts
        # ------------------------------------------------------

        self.connection_events = defaultdict(deque)

        # ------------------------------------------------------
        # Automatic block tracking
        # ------------------------------------------------------

        self.blocked_until = {}

        self.last_detection = {}

        # ------------------------------------------------------
        # Thread safety
        # ------------------------------------------------------

        self.lock = threading.RLock()

    # ==========================================================
    # CLEAN OLD EVENTS
    # ==========================================================

    def _cleanup(self, events, ip, window, now):

        queue = events[ip]

        cutoff = now - window

        while queue:

            first_event = queue[0]

            # Port-scan events are stored as:
            # (timestamp, destination_port)
            if isinstance(first_event, tuple):

                timestamp = first_event[0]

            # SYN / connection events store:
            # timestamp only
            else:

                timestamp = first_event

            if timestamp >= cutoff:
                break

            queue.popleft()

    # ==========================================================
    # CHECK BLOCK COOLDOWN
    # ==========================================================

    def _can_block(self, ip, now):

        last_time = self.last_detection.get(ip, 0)

        return (
            now - last_time
            >= self.BLOCK_COOLDOWN
        )


    def _get_block_duration(self, attack_type, ip=None):
        """
        Calculate block duration using attack type
        and repeated-attacker escalation.
        """

        base_duration = self.ATTACK_BLOCK_DURATION.get(
            attack_type,
            self.DEFAULT_BLOCK_DURATION
        )

        if not ip:
            return base_duration

        count = self.attack_counts.get(
            ip,
            0
        )

        level = min(
            count,
            self.MAX_ESCALATION_LEVEL
        )

        multiplier = self.ESCALATION_LEVELS.get(
            level,
            1
        )

        return base_duration * multiplier


    # ==========================================================
    # TEMPORARY BLOCK
    # ==========================================================

    def _temporary_block(self, ip, attack_type):

        with self.lock:

            # --------------------------------------------------
            # Count this attack
            # --------------------------------------------------

            self.attack_counts[ip] = (
                self.attack_counts.get(ip, 0) + 1
            )

            now = time.time()

            # --------------------------------------------------
            # Don't repeatedly block the same attacker
            # during the cooldown period.
            # --------------------------------------------------

            if not self._can_block(ip, now):
                return False

            # Start cooldown only after nftables confirms a successful block.

            # --------------------------------------------------
            # Calculate adaptive block duration
            # --------------------------------------------------

            block_duration = self._get_block_duration(
                attack_type,
                ip
            )

            # --------------------------------------------------
            # If administrator already manually blocked
            # this IP, don't schedule an automatic unblock.
            # --------------------------------------------------

            try:

                manual_block = (
                    ip in firewall.state["blocked_ips"]
                )

            except Exception:

                manual_block = False

            if manual_block:

                print(
                    "[Sentinel Attack Detector] "
                    f"{attack_type}: {ip} is already "
                    "manually blocked."
                )

                return False

            # --------------------------------------------------
            # Block through the real nftables firewall
            # --------------------------------------------------

            result = firewall.temporary_block_ip(
                ip
            )

            if not result.get("success"):

                print(
                    "[Sentinel Attack Detector] "
                    f"Failed to block {ip}: "
                    f"{result.get('message')}"
                )

                return False

            # Start cooldown only after a confirmed successful block.
            self.last_detection[ip] = time.time()

            # --------------------------------------------------
            # Store the ACTUAL adaptive expiry time
            # --------------------------------------------------

            unblock_time = (
                now + block_duration
            )

            self.blocked_until[ip] = unblock_time

            # --------------------------------------------------
            # Record security event
            # --------------------------------------------------

            security_events.add_event(

                attack_type=attack_type,

                source_ip=ip,

                action="TEMPORARILY_BLOCKED",

                duration=block_duration

            )

            print(
                "[Sentinel Attack Detector] "
                f"{attack_type} detected from {ip}. "
                f"Blocked for "
                f"{block_duration} seconds."
            )

        # ------------------------------------------------------
        # Schedule automatic unblock using the SAME adaptive
        # duration used above.
        # ------------------------------------------------------

        timer = threading.Timer(
            block_duration,
            self._temporary_unblock,
            args=(ip,)
        )

        timer.daemon = True
        timer.start()
        return True

    # ==========================================================
    # TEMPORARY UNBLOCK
    # ==========================================================

    def _temporary_unblock(self, ip):

        with self.lock:

            if ip not in self.blocked_until:
                return

            try:
                result = firewall.remove_temporary_block(ip)

                if result.get("success"):
                    self.blocked_until.pop(ip, None)

                    print(
                        "[Sentinel Attack Detector] "
                        f"Temporary block expired: {ip}"
                    )

                else:
                    print(
                        "[Sentinel Attack Detector] "
                        f"Failed to unblock {ip}: "
                        f"{result.get('message')}. "
                        "The block remains tracked for retry."
                    )

                    # Keep the IP tracked so its block is
                    # not silently forgotten.
                    retry_timer = threading.Timer(
                        30,
                        self._temporary_unblock,
                        args=(ip,)
                    )
                    retry_timer.daemon = True
                    retry_timer.start()

            except Exception as e:
                print(
                    "[Sentinel Attack Detector] "
                    f"Unblock error for {ip}: {e}. "
                    "The block remains tracked for retry."
                )

                retry_timer = threading.Timer(
                    30,
                    self._temporary_unblock,
                    args=(ip,)
                )
                retry_timer.daemon = True
                retry_timer.start()

    # ==========================================================
    # PORT SCAN DETECTION
    # ==========================================================

    def _check_port_scan(
        self,
        source_ip,
        destination_port,
        now
    ):

        if not destination_port:
            return False

        events = self.port_events[
            source_ip
        ]

        events.append(
            (
                now,
                destination_port
            )
        )

        self._cleanup(
            self.port_events,
            source_ip,
            self.PORT_SCAN_WINDOW,
            now
        )

        unique_ports = {
            port
            for timestamp, port in events
        }

        if len(unique_ports) >= self.PORT_SCAN_THRESHOLD:

            self._temporary_block(
                source_ip,
                "PORT_SCAN"
            )

            # Clear after detection so we don't
            # repeatedly trigger from the same burst.
            events.clear()

            return True

        return False

    # ==========================================================
    # SYN FLOOD DETECTION
    # ==========================================================

    def _check_syn_flood(
        self,
        source_ip,
        now
    ):

        events = self.syn_events[
            source_ip
        ]

        events.append(now)

        self._cleanup(
            self.syn_events,
            source_ip,
            self.SYN_WINDOW,
            now
        )

        if len(events) >= self.SYN_THRESHOLD:

            self._temporary_block(
                source_ip,
                "SYN_FLOOD"
            )

            events.clear()

            return True

        return False

    # ==========================================================
    # CONNECTION RATE DETECTION
    # ==========================================================

    def _check_connection_rate(
        self,
        source_ip,
        now
    ):

        events = self.connection_events[
            source_ip
        ]

        events.append(now)

        self._cleanup(
            self.connection_events,
            source_ip,
            self.CONNECTION_WINDOW,
            now
        )

        if (
            len(events)
            >= self.CONNECTION_THRESHOLD
        ):

            self._temporary_block(
                source_ip,
                "EXCESSIVE_CONNECTION_RATE"
            )

            events.clear()

            return True

        return False

    # ==========================================================
    # PROCESS PACKET
    # ==========================================================

    def inspect_packet(self, packet):

        """
        Inspect one captured IPv4 TCP packet.

        Only an initial TCP SYN (SYN set, ACK clear) contributes to
        port-scan, SYN-flood, and connection-rate detection.
        Returns a dictionary for a detected attack, otherwise None.
        """

        try:
            if not packet.haslayer("IP") or not packet.haslayer("TCP"):
                return None

            ip_layer = packet["IP"]
            source_ip = ip_layer.src
            destination_ip = ip_layer.dst

            if (
                source_ip.startswith("127.")
                or destination_ip.startswith("127.")
            ):
                return None

            tcp = packet["TCP"]
            flags = int(tcp.flags)
            syn = bool(flags & 0x02)
            ack = bool(flags & 0x10)

            # Ignore ACKs and all other non-initial TCP traffic.
            if not syn or ack:
                return None

            destination_port = int(tcp.dport)
            if not 1 <= destination_port <= 65535:
                return None

            now = time.time()

            # Both packet-capture callbacks share this detector.
            # Serialize their counters; RLock permits nested block calls.
            with self.lock:
                port_scan = self._check_port_scan(
                    source_ip,
                    destination_port,
                    now
                )

                if port_scan:
                    return {
                        "detected": True,
                        "type": "PORT_SCAN",
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "timestamp": now,
                    }

                syn_attack = self._check_syn_flood(source_ip, now)
                if syn_attack:
                    return {
                        "detected": True,
                        "type": "SYN_FLOOD",
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "timestamp": now,
                    }

                connection_attack = self._check_connection_rate(
                    source_ip,
                    now
                )
                if connection_attack:
                    return {
                        "detected": True,
                        "type": "EXCESSIVE_CONNECTION_RATE",
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "timestamp": now,
                    }

            return None

        except Exception as e:
            print(
                "[Sentinel Attack Detector] "
                f"Packet inspection error: {e}"
            )
            return None


# ==========================================================
# GLOBAL ATTACK DETECTOR
# ==========================================================

attack_detector = AttackDetector()
