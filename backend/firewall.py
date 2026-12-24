"""
Sentinel Firewall
Firewall Management Module
Real nftables Enforcement

Supports:
- IPv4 blocking
- IPv6 blocking
- TCP port blocking
- UDP port blocking
- Domain blocking through DNS resolution
- Input, output and forwarded traffic
"""

import ipaddress
import json
import os
import re
import shutil
import socket
import time
import subprocess
import threading


class FirewallManager:

    TABLE_FAMILY = "inet"
    TABLE_NAME = "sentinel"

    INPUT_CHAIN = "input"
    OUTPUT_CHAIN = "output"
    FORWARD_CHAIN = "forward"

    IPV4_SET = "blocked_ipv4"
    IPV6_SET = "blocked_ipv6"

    TCP_PORT_SET = "blocked_tcp_ports"
    UDP_PORT_SET = "blocked_udp_ports"

    DOMAIN_REFRESH_INTERVAL = 30

    STATE_FILE = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "config",
        "firewall_rules.json"
    )

    def __init__(self):

        self.engine = "nftables"

        self.state = {
            "enabled": True,
            "blocked_ips": [],
            "blocked_ports": [],
            "blocked_domains": [],
            "domain_ip_map": {}
        }

        self._state_lock = threading.RLock()

        self._load_state()

        # Start background DNS refresh for blocked domains
        self._domain_refresh_thread = threading.Thread(
            target=self._domain_refresh_loop,
            daemon=True
        )

        self._domain_refresh_thread.start()

    # =========================================================
    # STATE MANAGEMENT
    # =========================================================

    def _load_state(self):

        try:

            os.makedirs(
                os.path.dirname(self.STATE_FILE),
                exist_ok=True
            )

            if os.path.exists(self.STATE_FILE):

                with open(
                    self.STATE_FILE,
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                    if isinstance(data, dict):

                        self.state["enabled"] = data.get(
                            "enabled",
                            True
                        )

                        self.state["blocked_ips"] = data.get(
                            "blocked_ips",
                            []
                        )

                        self.state["blocked_ports"] = data.get(
                            "blocked_ports",
                            []
                        )

                        self.state["blocked_domains"] = data.get(
                            "blocked_domains",
                            []
                        )
                        self.state["domain_ip_map"] = data.get(
                            "domain_ip_map",
                            {}
                        )

        except Exception as e:

            print("[Sentinel Firewall] State load error:", e)

    def _save_state(self):

        try:

            os.makedirs(
                os.path.dirname(self.STATE_FILE),
                exist_ok=True
            )

            temp_file = self.STATE_FILE + ".tmp"

            with open(
                temp_file,
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    self.state,
                    file,
                    indent=4
                )

            os.replace(
                temp_file,
                self.STATE_FILE
            )

        except Exception as e:

            print("[Sentinel Firewall] State save error:", e)

    # =========================================================
    # NFTABLES COMMAND HELPER
    # =========================================================

    def _run_nft(self, args, timeout=5):

        try:

            return subprocess.run(
                ["nft"] + args,
                capture_output=True,
                text=True,
                timeout=timeout
            )

        except Exception as e:

            print("[Sentinel Firewall] nft error:", e)

            return None

    def _error_message(self, result):

        if result is None:
            return "Unable to execute nft command."

        error = result.stderr.strip()

        if error:
            return error

        return "nft command failed."

    # =========================================================
    # AVAILABILITY
    # =========================================================

    def is_available(self):

        return shutil.which("nft") is not None

    # =========================================================
    # TABLE / CHAIN / SET CREATION
    # =========================================================

    def _table_exists(self):

        result = self._run_nft(
            [
                "list",
                "table",
                self.TABLE_FAMILY,
                self.TABLE_NAME
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _chain_exists(self, chain):

        result = self._run_nft(
            [
                "list",
                "chain",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                chain
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _set_exists(self, set_name):

        result = self._run_nft(
            [
                "list",
                "set",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                set_name
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _create_table(self):

        if self._table_exists():
            return True

        result = self._run_nft(
            [
                "add",
                "table",
                self.TABLE_FAMILY,
                self.TABLE_NAME
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _create_set(self, set_name, set_type):

        if self._set_exists(set_name):
            return True

        result = self._run_nft(
            [
                "add",
                "set",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                set_name,
                "{",
                "type",
                set_type,
                ";",
                "}"
            ]
        )

        if result is None:
            return False

        return result.returncode == 0

    def _create_chain(self, chain, hook):

        if self._chain_exists(chain):
            return True

        result = self._run_nft(
            [
                "add",
                "chain",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                chain,
                "{",
                "type",
                "filter",
                "hook",
                hook,
                "priority",
                "0",
                ";",
                "policy",
                "accept",
                ";",
                "}"
            ]
        )

        if result is None:
            return False

        return result.returncode == 0

    # =========================================================
    # RULE MANAGEMENT
    # =========================================================

    def _chain_rules(self, chain):

        result = self._run_nft(
            [
                "list",
                "chain",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                chain
            ]
        )

        if result is None or result.returncode != 0:
            return ""

        return result.stdout

    def _add_rule(self, chain, rule):

        result = self._run_nft(
            [
                "list",
                "chain",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                chain
            ]
        )

        rule_text = " ".join(rule)

        if result is not None and result.returncode == 0:

            for line in result.stdout.splitlines():

                existing = line.strip()

                # nftables adds packet/byte counters to rules.
                # Compare only the actual rule expression.
                if "counter" in existing:

                    existing_rule = existing.split(
                        "counter",
                        1
                    )[0].strip()

                    requested_rule = rule_text.split(
                        "counter",
                        1
                    )[0].strip()

                    if existing_rule == requested_rule:
                        return True

                elif existing == rule_text:

                    return True

        result = self._run_nft(
            [
                "add",
                "rule",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                chain
            ] + rule
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _ensure_rules(self):

        # IPv4 input
        if not self._add_rule(
            self.INPUT_CHAIN,
            [
                "ip",
                "saddr",
                "@" + self.IPV4_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # IPv4 output
        if not self._add_rule(
            self.OUTPUT_CHAIN,
            [
                "ip",
                "daddr",
                "@" + self.IPV4_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # IPv4 forwarded traffic
        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "ip",
                "saddr",
                "@" + self.IPV4_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "ip",
                "daddr",
                "@" + self.IPV4_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # IPv6 input
        if not self._add_rule(
            self.INPUT_CHAIN,
            [
                "ip6",
                "saddr",
                "@" + self.IPV6_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # IPv6 output
        if not self._add_rule(
            self.OUTPUT_CHAIN,
            [
                "ip6",
                "daddr",
                "@" + self.IPV6_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # IPv6 forwarding
        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "ip6",
                "saddr",
                "@" + self.IPV6_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "ip6",
                "daddr",
                "@" + self.IPV6_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # TCP destination ports
        if not self._add_rule(
            self.OUTPUT_CHAIN,
            [
                "tcp",
                "dport",
                "@" + self.TCP_PORT_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "tcp",
                "dport",
                "@" + self.TCP_PORT_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        # UDP destination ports
        if not self._add_rule(
            self.OUTPUT_CHAIN,
            [
                "udp",
                "dport",
                "@" + self.UDP_PORT_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        if not self._add_rule(
            self.FORWARD_CHAIN,
            [
                "udp",
                "dport",
                "@" + self.UDP_PORT_SET,
                "counter",
                "drop"
            ]
        ):
            return False

        return True

    # =========================================================
    # INITIALIZE SENTINEL FIREWALL
    # =========================================================

    def initialize(self):

        if not self.is_available():

            return {
                "success": False,
                "message": "nft command not installed."
            }

        if not self._create_table():

            return {
                "success": False,
                "message": "Unable to create Sentinel nftables table."
            }

        # IP sets
        if not self._create_set(
            self.IPV4_SET,
            "ipv4_addr"
        ):
            return {
                "success": False,
                "message": "Unable to create IPv4 block set."
            }

        if not self._create_set(
            self.IPV6_SET,
            "ipv6_addr"
        ):
            return {
                "success": False,
                "message": "Unable to create IPv6 block set."
            }

        # Port sets
        if not self._create_set(
            self.TCP_PORT_SET,
            "inet_service"
        ):
            return {
                "success": False,
                "message": "Unable to create TCP port set."
            }

        if not self._create_set(
            self.UDP_PORT_SET,
            "inet_service"
        ):
            return {
                "success": False,
                "message": "Unable to create UDP port set."
            }

        # Chains
        if not self._create_chain(
            self.INPUT_CHAIN,
            "input"
        ):
            return {
                "success": False,
                "message": "Unable to create input chain."
            }

        if not self._create_chain(
            self.OUTPUT_CHAIN,
            "output"
        ):
            return {
                "success": False,
                "message": "Unable to create output chain."
            }

        if not self._create_chain(
            self.FORWARD_CHAIN,
            "forward"
        ):
            return {
                "success": False,
                "message": "Unable to create forward chain."
            }

        if not self._ensure_rules():

            return {
                "success": False,
                "message": "Unable to create Sentinel firewall rules."
            }

        # Restore saved IP blocks
        for ip in list(self.state["blocked_ips"]):

            self._add_ip_to_set(ip)

        # Restore saved port blocks
        for port in list(self.state["blocked_ports"]):

            self._add_port_to_sets(port)

        # Restore saved domains
        for domain in list(self.state["blocked_domains"]):

            self._block_domain_ips(domain)

        self.state["enabled"] = True
        self._save_state()

        return {
            "success": True,
            "message": "Sentinel nftables firewall initialized."
        }

    # =========================================================
    # IP HELPERS
    # =========================================================

    def _add_ip_to_set(self, ip):

        address = ipaddress.ip_address(ip)

        set_name = (
            self.IPV4_SET
            if address.version == 4
            else self.IPV6_SET
        )

        result = self._run_nft(
            [
                "add",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                set_name,
                "{",
                str(address),
                "}"
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    def _remove_ip_from_set(self, ip):

        address = ipaddress.ip_address(ip)

        set_name = (
            self.IPV4_SET
            if address.version == 4
            else self.IPV6_SET
        )

        result = self._run_nft(
            [
                "delete",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                set_name,
                "{",
                str(address),
                "}"
            ]
        )

        return (
            result is not None
            and result.returncode == 0
        )

    # =========================================================
    # TEMPORARY AUTOMATIC IP BLOCK
    # =========================================================

    def temporary_block_ip(self, ip):

        try:

            address = ipaddress.ip_address(ip)

        except ValueError:

            return {
                "success": False,
                "message": f"Invalid IP address: {ip}"
            }

        normalized_ip = str(address)

        # Make sure the nftables table and sets exist.
        result = self.initialize()

        if not result.get("success"):

            return result

        # ------------------------------------------------------
        # If administrator already permanently blocked this IP,
        # don't create a temporary block.
        # ------------------------------------------------------

        with self._state_lock:

            if normalized_ip in self.state["blocked_ips"]:

                return {
                    "success": True,
                    "message":
                        f"{normalized_ip} is already permanently blocked.",
                    "temporary": False
                }

        # ------------------------------------------------------
        # Add directly to nftables.
        #
        # IMPORTANT:
        # We intentionally DO NOT modify:
        #
        # self.state["blocked_ips"]
        #
        # and we DO NOT call:
        #
        # self._save_state()
        #
        # Therefore this is temporary only.
        # ------------------------------------------------------

        if not self._add_ip_to_set(normalized_ip):

            return {
                "success": False,
                "message":
                    f"Failed to temporarily block {normalized_ip}."
            }

        return {
            "success": True,
            "message":
                f"{normalized_ip} temporarily blocked.",
            "type": "temporary_ip",
            "target": normalized_ip,
            "temporary": True
        }


    # =========================================================
    # REMOVE TEMPORARY AUTOMATIC IP BLOCK
    # =========================================================

    def remove_temporary_block(self, ip):

        try:

            address = ipaddress.ip_address(ip)

        except ValueError:

            return {
                "success": False,
                "message": f"Invalid IP address: {ip}"
            }

        normalized_ip = str(address)

        # ------------------------------------------------------
        # IMPORTANT:
        # If the administrator manually blocked this IP while
        # the automatic block was active, DON'T remove it.
        # ------------------------------------------------------

        with self._state_lock:

            if normalized_ip in self.state["blocked_ips"]:

                return {
                    "success": True,
                    "message":
                        f"{normalized_ip} remains permanently blocked.",
                    "temporary": False
                }

        # ------------------------------------------------------
        # Remove only from nftables.
        # ------------------------------------------------------

        removed = self._remove_ip_from_set(normalized_ip)

        if not removed:
            return {
                "success": False,
                "message":
                    f"nftables could not confirm removal of {normalized_ip}.",
                "type": "temporary_ip",
                "target": normalized_ip,
                "temporary": True
            }

        return {
            "success": True,
            "message":
                f"{normalized_ip} temporary block removed.",
            "type": "temporary_ip",
            "target": normalized_ip,
            "temporary": True
        }



    # =========================================================
    # BLOCK IP
    # =========================================================

    def block_ip(self, ip):

        try:

            address = ipaddress.ip_address(ip)

        except ValueError:

            return {
                "success": False,
                "message": f"Invalid IP address: {ip}"
            }

        result = self.initialize()

        if not result["success"]:

            return result

        normalized_ip = str(address)

        if normalized_ip in self.state["blocked_ips"]:

            return {
                "success": True,
                "message": f"{normalized_ip} is already blocked.",
                "type": "ip",
                "target": normalized_ip
            }

        if not self._add_ip_to_set(normalized_ip):

            return {
                "success": False,
                "message": f"Failed to block IP {normalized_ip}."
            }

        self.state["blocked_ips"].append(normalized_ip)

        self.state["blocked_ips"] = sorted(
            set(self.state["blocked_ips"])
        )

        self._save_state()

        return {
            "success": True,
            "message": f"{normalized_ip} has been blocked.",
            "type": "ip",
            "target": normalized_ip
        }

    # =========================================================
    # ALLOW / UNBLOCK IP
    # =========================================================

    def allow_ip(self, ip):

        try:

            address = ipaddress.ip_address(ip)

        except ValueError:

            return {
                "success": False,
                "message": f"Invalid IP address: {ip}"
            }

        normalized_ip = str(address)

        if not self._table_exists():

            return {
                "success": True,
                "message": f"{normalized_ip} is not blocked."
            }

        self._remove_ip_from_set(normalized_ip)

        if normalized_ip in self.state["blocked_ips"]:

            self.state["blocked_ips"].remove(
                normalized_ip
            )

        self._save_state()

        return {
            "success": True,
            "message": f"{normalized_ip} has been unblocked.",
            "type": "ip",
            "target": normalized_ip
        }

    # =========================================================
    # PORT HELPERS
    # =========================================================

    def _add_port_to_sets(self, port):

        tcp_result = self._run_nft(
            [
                "add",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                self.TCP_PORT_SET,
                "{",
                str(port),
                "}"
            ]
        )

        udp_result = self._run_nft(
            [
                "add",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                self.UDP_PORT_SET,
                "{",
                str(port),
                "}"
            ]
        )

        return (
            tcp_result is not None
            and tcp_result.returncode == 0
            and udp_result is not None
            and udp_result.returncode == 0
        )

    def _remove_port_from_sets(self, port):

        self._run_nft(
            [
                "delete",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                self.TCP_PORT_SET,
                "{",
                str(port),
                "}"
            ]
        )

        self._run_nft(
            [
                "delete",
                "element",
                self.TABLE_FAMILY,
                self.TABLE_NAME,
                self.UDP_PORT_SET,
                "{",
                str(port),
                "}"
            ]
        )

    # =========================================================
    # BLOCK PORT
    # =========================================================

    def block_port(self, port):

        try:

            port = int(port)

        except (ValueError, TypeError):

            return {
                "success": False,
                "message": "Invalid port."
            }

        if port < 1 or port > 65535:

            return {
                "success": False,
                "message": "Port must be between 1 and 65535."
            }

        result = self.initialize()

        if not result["success"]:
            return result

        if port in self.state["blocked_ports"]:

            return {
                "success": True,
                "message": f"Port {port} is already blocked.",
                "type": "port",
                "target": port
            }

        if not self._add_port_to_sets(port):

            return {
                "success": False,
                "message": f"Failed to block port {port}."
            }

        self.state["blocked_ports"].append(port)

        self.state["blocked_ports"] = sorted(
            set(self.state["blocked_ports"])
        )

        self._save_state()

        return {
            "success": True,
            "message": f"Port {port} has been blocked for TCP and UDP.",
            "type": "port",
            "target": port
        }

    # =========================================================
    # ALLOW / UNBLOCK PORT
    # =========================================================

    def allow_port(self, port):

        try:

            port = int(port)

        except (ValueError, TypeError):

            return {
                "success": False,
                "message": "Invalid port."
            }

        if port < 1 or port > 65535:

            return {
                "success": False,
                "message": "Port must be between 1 and 65535."
            }

        if self._table_exists():

            self._remove_port_from_sets(port)

        if port in self.state["blocked_ports"]:

            self.state["blocked_ports"].remove(port)

        self._save_state()

        return {
            "success": True,
            "message": f"Port {port} has been unblocked.",
            "type": "port",
            "target": port
        }

    # =========================================================
    # DOMAIN VALIDATION
    # =========================================================

    def _normalize_domain(self, domain):

        domain = str(domain).strip().lower()

        # Remove URL scheme
        domain = re.sub(
            r"^https?://",
            "",
            domain
        )

        # Remove path
        domain = domain.split("/")[0]

        # Remove port
        domain = domain.split(":")[0]

        # Remove trailing dot
        domain = domain.rstrip(".")

        # Basic domain validation
        if not domain:

            return None

        if len(domain) > 253:

            return None

        if not re.match(
            r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
            domain
        ):

            return None

        return domain

    # =========================================================
    # DOMAIN RESOLUTION
    # =========================================================

    def _resolve_domain(self, domain):

        addresses = set()

        try:

            results = socket.getaddrinfo(
                domain,
                None,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM
            )

            for result in results:

                address = result[4][0]

                try:

                    ipaddress.ip_address(address)

                    addresses.add(address)

                except ValueError:

                    pass

        except socket.gaierror:

            return []

        except Exception as e:

            print(
                "[Sentinel Firewall] Domain resolution error:",
                e
            )

            return []

        return sorted(addresses)

    # =========================================================
    # DOMAIN REFRESH
    # =========================================================



    def _refresh_domain(self, domain):

        normalized_domain = self._normalize_domain(domain)

        if not normalized_domain:
            return False

        new_addresses = set(
            self._resolve_domain(normalized_domain)
        )

        if not new_addresses:
            print(
                f"[Sentinel Firewall] DNS refresh failed for "
                f"{normalized_domain}"
            )
            return False

        old_addresses = set(
            self.state["domain_ip_map"].get(
                normalized_domain,
                []
            )
        )

        # Find addresses used by other blocked domains
        other_domain_addresses = set()

        for other_domain, addresses in self.state[
            "domain_ip_map"
        ].items():

            if other_domain != normalized_domain:

                other_domain_addresses.update(
                    addresses
                )

        manual_ips = set(
            self.state["blocked_ips"]
        )

        # Remove stale addresses
        stale_addresses = (
            old_addresses
            - new_addresses
        )

        for address in stale_addresses:

            if (
                address not in manual_ips
                and address not in other_domain_addresses
            ):

                self._remove_ip_from_set(address)

        # Add new addresses
        added_addresses = (
            new_addresses
            - old_addresses
        )

        for address in added_addresses:

            self._add_ip_to_set(address)

        # Save the latest DNS result
        self.state["domain_ip_map"][
            normalized_domain
        ] = sorted(new_addresses)

        self._save_state()

        if added_addresses or stale_addresses:

            print(
                f"[Sentinel Firewall] DNS refreshed: "
                f"{normalized_domain} | "
                f"Added: {sorted(added_addresses)} | "
                f"Removed: {sorted(stale_addresses)}"
            )

        return True


    def _refresh_all_domains(self):

        domains = list(
            self.state["blocked_domains"]
        )

        for domain in domains:

            try:

                self._refresh_domain(domain)

            except Exception as e:

                print(
                    "[Sentinel Firewall] Domain refresh error:",
                    domain,
                    e
                )


    def _domain_refresh_loop(self):

        while True:

            try:

                if self.state["blocked_domains"]:

                    self._refresh_all_domains()

            except Exception as e:

                print(
                    "[Sentinel Firewall] Background DNS refresh error:",
                    e
                )

            time.sleep(
                self.DOMAIN_REFRESH_INTERVAL
            )


    # =========================================================
    # BLOCK RESOLVED DOMAIN IPs
    # =========================================================

    # =========================================================
    # BLOCK RESOLVED DOMAIN IPs
    # =========================================================

    def _block_domain_ips(self, domain):

        normalized_domain = self._normalize_domain(
            domain
        )

        if not normalized_domain:
            return []

        addresses = self._resolve_domain(
            normalized_domain
        )

        blocked = []

        for address in addresses:

            if self._add_ip_to_set(address):

                blocked.append(address)

        # Keep domain-to-IP mapping synchronized
        if addresses:

            self.state["domain_ip_map"][
                normalized_domain
            ] = sorted(
                set(addresses)
            )

        return blocked

    # =========================================================
    # BLOCK DOMAIN
    # =========================================================

    def block_domain(self, domain):

        normalized_domain = self._normalize_domain(
            domain
        )

        if not normalized_domain:

            return {
                "success": False,
                "message": f"Invalid domain: {domain}"
            }

        result = self.initialize()

        if not result["success"]:
            return result

        addresses = self._resolve_domain(
            normalized_domain
        )

        if not addresses:

            return {
                "success": False,
                "message": (
                    f"Could not resolve {normalized_domain}. "
                    "No firewall rule was added."
                )
            }

        # Add resolved addresses to nftables
        blocked_addresses = []

        for address in addresses:

            if self._add_ip_to_set(address):

                blocked_addresses.append(address)

        # Register the domain
        if normalized_domain not in self.state["blocked_domains"]:

            self.state["blocked_domains"].append(
                normalized_domain
            )

        self.state["blocked_domains"] = sorted(
            set(self.state["blocked_domains"])
        )

        # Store domain-specific IP mapping
        self.state["domain_ip_map"][
            normalized_domain
        ] = sorted(
            set(addresses)
        )

        self._save_state()

        return {
            "success": True,
            "message": (
                f"{normalized_domain} has been blocked."
            ),
            "type": "domain",
            "target": normalized_domain,
            "resolved_ips": addresses
        }

    # =========================================================
    # UNBLOCK DOMAIN
    # =========================================================

    def allow_domain(self, domain):

        normalized_domain = self._normalize_domain(
            domain
        )

        if not normalized_domain:

            return {
                "success": False,
                "message": f"Invalid domain: {domain}"
            }

        if normalized_domain not in self.state["blocked_domains"]:

            return {
                "success": True,
                "message": (
                    f"{normalized_domain} is not blocked."
                )
            }

        # Get the IPs that were stored specifically
        # for this domain.
        addresses = self.state[
            "domain_ip_map"
        ].get(
            normalized_domain,
            []
        )

        # Remove domain IPs only when they are not
        # independently blocked by the user.
        manual_ips = set(
            self.state["blocked_ips"]
        )

        for address in addresses:

            if address not in manual_ips:

                self._remove_ip_from_set(
                    address
                )

        # Remove domain from blocked list
        self.state["blocked_domains"].remove(
            normalized_domain
        )

        # Remove domain-to-IP mapping
        self.state["domain_ip_map"].pop(
            normalized_domain,
            None
        )

        self._save_state()

        return {
            "success": True,
            "message": (
                f"{normalized_domain} has been unblocked."
            ),
            "type": "domain",
            "target": normalized_domain,
            "removed_ips": addresses
        }

    # =========================================================
    # GET BLOCKED IPs
    # =========================================================

    def get_blocked_ips(self):

        blocked = set()

        for ip in self.state["blocked_ips"]:

            blocked.add(ip)

        if not self._table_exists():

            return sorted(blocked)

        for set_name, version in [
            (self.IPV4_SET, 4),
            (self.IPV6_SET, 6)
        ]:

            result = self._run_nft(
                [
                    "list",
                    "set",
                    self.TABLE_FAMILY,
                    self.TABLE_NAME,
                    set_name
                ]
            )

            if result is None or result.returncode != 0:
                continue

            for line in result.stdout.splitlines():

                if "elements" not in line:
                    continue

                values = line.split(
                    "=",
                    1
                )

                if len(values) != 2:
                    continue

                values = values[1]

                values = values.replace(
                    "{",
                    ""
                )

                values = values.replace(
                    "}",
                    ""
                )

                values = values.replace(
                    ",",
                    " "
                )

                for value in values.split():

                    try:

                        address = ipaddress.ip_address(
                            value
                        )

                        if address.version == version:
                            blocked.add(str(address))

                    except ValueError:
                        pass

        return sorted(blocked)

    # =========================================================
    # GET RULES
    # =========================================================

    def get_rules(self):

        if not self.is_available():
            return []

        try:

            result = self._run_nft(
                [
                    "list",
                    "ruleset"
                ]
            )

            if result is None or result.returncode != 0:
                return []

            return result.stdout.splitlines()

        except Exception:

            return []

    def get_sentinel_rules(self):

        if not self.is_available():
            return []

        try:

            result = self._run_nft(
                [
                    "list",
                    "table",
                    self.TABLE_FAMILY,
                    self.TABLE_NAME
                ]
            )

            if result is None or result.returncode != 0:
                return []

            return result.stdout.splitlines()

        except Exception:

            return []

    def restart(self):

        result = self.initialize()

        return result


    # =========================================================
    # FIREWALL STATUS
    # =========================================================

    def get_status(self):

        if not self.is_available():

            return {
                "running": False,
                "enabled": False,
                "engine": self.engine,
                "message": "nft command not installed"
            }

        table_exists = self._table_exists()

        enabled = (
            self.state.get("enabled", True)
            and table_exists
        )

        return {
            "running": enabled,
            "enabled": enabled,
            "engine": self.engine,
            "message": (
                "Firewall is active"
                if enabled
                else "Firewall is disabled"
            )
        }

    # =========================================================
    # DISABLE FIREWALL
    # =========================================================

    def disable(self):

        try:

            if self._table_exists():

                result = self._run_nft(
                    [
                        "delete",
                        "table",
                        self.TABLE_FAMILY,
                        self.TABLE_NAME
                    ]
                )

                if result is None or result.returncode != 0:

                    return {
                        "success": False,
                        "message": self._error_message(result)
                    }

            self.state["enabled"] = False

            self._save_state()

            return {
                "success": True,
                "message": "Sentinel Firewall disabled."
            }

        except Exception as e:

            return {
                "success": False,
                "message": str(e)
            }


    # =========================================================
    # RESET FIREWALL RULES
    # =========================================================

    def reset(self):

        try:

            if self._table_exists():

                result = self._run_nft(
                    [
                        "delete",
                        "table",
                        self.TABLE_FAMILY,
                        self.TABLE_NAME
                    ]
                )

                if result is None or result.returncode != 0:

                    return {
                        "success": False,
                        "message": self._error_message(result)
                    }

            self.state = {
                "enabled": True,
                "blocked_ips": [],
                "blocked_ports": [],
                "blocked_domains": [],
                "domain_ip_map": {}
            }

            self._save_state()

            result = self.initialize()

            if not result["success"]:

                return result

            return {
                "success": True,
                "message": "All firewall rules have been reset."
            }

        except Exception as e:

            return {
                "success": False,
                "message": str(e)
            }

    # =========================================================
    # FIREWALL STATUS
    # =========================================================

    def get_status(self):

        if not self.is_available():

            return {
                "running": False,
                "enabled": False,
                "engine": self.engine,
                "message": "nft command not installed"
            }

        table_exists = self._table_exists()

        enabled = (
            self.state.get("enabled", True)
            and table_exists
        )

        return {
            "running": enabled,
            "enabled": enabled,
            "engine": self.engine,
            "message": (
                "Firewall is active"
                if enabled
                else "Firewall is disabled"
            )
        }

    # =========================================================
    # SUMMARY
    # =========================================================

    def get_summary(self):

        status = self.get_status()

        rules = self.get_rules()

        sentinel_rules = self.get_sentinel_rules()

        blocked_ips = self.get_blocked_ips()

        return {

            "engine": self.engine,

            "running": status["running"],

            "enabled": status.get(
                "enabled",
                False
            ),

            "blocked_ip_count": len(
                blocked_ips
            ),

            "blocked_port_count": len(
                self.state["blocked_ports"]
            ),

            "blocked_domain_count": len(
                self.state["blocked_domains"]
            ),

            "message": status["message"],

            "rule_count": len(rules),

            "sentinel_rule_count": len(
                sentinel_rules
            ),

            "blocked_ips": blocked_ips,

            "blocked_ip_count": len(
                blocked_ips
            ),

            "blocked_ports": self.state[
                "blocked_ports"
            ],

            "blocked_domains": self.state[
                "blocked_domains"
            ],

            "blocked_domain_count": len(
                self.state["blocked_domains"]
            ),

            "rules": rules,

            "sentinel_rules": sentinel_rules

        }


firewall = FirewallManager()