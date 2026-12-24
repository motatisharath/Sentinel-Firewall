"""
Sentinel Firewall
Advanced Network Monitoring Module

Features:
- CPU monitoring
- RAM monitoring
- Disk monitoring
- Network interface monitoring
- Live packet capture using Scapy
- DNS domain detection
- TLS SNI domain detection
- Top network traffic
- Packet counting
- Traffic direction
"""

import psutil
import time
import socket
import struct
import threading

from backend.devices import device_scanner

from backend.attack_detector import attack_detector


# ==========================================================
# SCAPY
# ==========================================================

try:
    from scapy.all import (
        sniff,
        IP,
        TCP,
        UDP,
        ICMP,
        DNS,
        DNSRR
    )

    SCAPY_AVAILABLE = True

except ImportError:
    SCAPY_AVAILABLE = False


# ==========================================================
# MONITORING CLASS
# ==========================================================

class Monitoring:

    def __init__(self):

        # --------------------------------------------------
        # Network speed
        # --------------------------------------------------

        self.previous_net = psutil.net_io_counters()

        self.previous_time = time.time()


        # --------------------------------------------------
        # Traffic storage
        # --------------------------------------------------

        self.traffic = {}

        self.traffic_lock = threading.Lock()

        self.device_traffic = {}
        self.device_traffic_lock = threading.Lock()

        self.lan_interface = "enp2s0"
        self.lan_subnet = "10.50."

        # Cached DHCP/ARP device information.
        # This prevents an expensive network scan for every packet.
        self.device_cache = {}
        self.device_cache_lock = threading.Lock()
        self.device_cache_time = 0.0
        self.device_cache_interval = 5.0

        # --------------------------------------------------
        # Per-device traffic
        # --------------------------------------------------

        self.device_traffic = {}

        self.device_traffic_lock = threading.Lock()


        # --------------------------------------------------
        # DNS cache
        # --------------------------------------------------

        self.dns_cache = {}

        self.dns_lock = threading.Lock()


        # --------------------------------------------------
        # Pending DNS queries
        # --------------------------------------------------

        self.pending_dns = {}

        self.pending_dns_lock = threading.Lock()

        # --------------------------------------------------
        # TLS ClientHello buffers
        # --------------------------------------------------
        # TLS ClientHello messages can be split across
        # multiple TCP packets. Keep a small per-connection
        # buffer so SNI can still be extracted.

        self.tls_buffers = {}

        self.tls_buffers_lock = threading.Lock()

        self.tls_buffer_max = 16384


        # --------------------------------------------------
        # Local IP addresses
        # --------------------------------------------------

        self.local_ips = set()

        self.update_local_ips()


        # --------------------------------------------------
        # Packet counter
        # --------------------------------------------------

        self.packet_count = 0

        self.packet_lock = threading.Lock()


        # --------------------------------------------------
        # Sniffer state
        # --------------------------------------------------

        self.sniffer_running = False

        self.sniffer_thread = None

        self.dns_thread = None


        # --------------------------------------------------
        # Start packet monitoring
        # --------------------------------------------------

        self.start_packet_monitoring()


    # ======================================================
    # LOCAL IP ADDRESSES
    # ======================================================

    def update_local_ips(self):

        local_ips = set()

        try:

            interfaces = psutil.net_if_addrs()

            for addresses in interfaces.values():

                for address in addresses:

                    if address.family in (
                        socket.AF_INET,
                        socket.AF_INET6
                    ):

                        local_ips.add(
                            address.address.split("%")[0]
                        )

        except Exception as e:

            print(
                "[Sentinel] Failed to get local IPs:",
                e
            )


        # Always include localhost

        local_ips.add("127.0.0.1")
        local_ips.add("::1")


        self.local_ips = local_ips


    # ======================================================
    # CPU
    # ======================================================

    def cpu(self):

        try:

            return round(
                psutil.cpu_percent(interval=None),
                1
            )

        except Exception:

            return 0.0


    # ======================================================
    # RAM
    # ======================================================

    def ram(self):

        try:

            memory = psutil.virtual_memory()

            return {

                "percent": round(
                    memory.percent,
                    1
                ),

                "used": round(
                    memory.used / (1024 ** 3),
                    2
                ),

                "total": round(
                    memory.total / (1024 ** 3),
                    2
                )

            }

        except Exception:

            return {

                "percent": 0.0,

                "used": 0.0,

                "total": 0.0

            }


    # ======================================================
    # DISK
    # ======================================================

    def disk(self):

        try:

            disk = psutil.disk_usage("/")

            return {

                "percent": round(
                    disk.percent,
                    1
                ),

                "used": round(
                    disk.used / (1024 ** 3),
                    2
                ),

                "total": round(
                    disk.total / (1024 ** 3),
                    2
                )

            }

        except Exception:

            return {

                "percent": 0.0,

                "used": 0.0,

                "total": 0.0

            }


    # ======================================================
    # NETWORK SPEED
    # ======================================================

    def network_speed(self):

        try:

            current = psutil.net_io_counters()

            now = time.time()

            elapsed = (
                now - self.previous_time
            )


            if elapsed <= 0:

                elapsed = 1


            upload = (

                current.bytes_sent -
                self.previous_net.bytes_sent

            ) / elapsed


            download = (

                current.bytes_recv -
                self.previous_net.bytes_recv

            ) / elapsed


            self.previous_net = current

            self.previous_time = now


            return {

                "upload": round(
                    max(upload, 0),
                    2
                ),

                "download": round(
                    max(download, 0),
                    2
                ),

                "sent": current.packets_sent,

                "received": current.packets_recv

            }

        except Exception:

            return {

                "upload": 0,

                "download": 0,

                "sent": 0,

                "received": 0

            }


    # ======================================================
    # NETWORK INTERFACES
    # ======================================================

    def interfaces(self):

        result = []

        try:

            stats = psutil.net_if_stats()

            addresses = psutil.net_if_addrs()


            for name, interface_stats in stats.items():

                # Ignore loopback from interface display

                if name == "lo":

                    continue


                ip_address = "N/A"


                if name in addresses:

                    for address in addresses[name]:

                        if (
                            address.family ==
                            socket.AF_INET
                        ):

                            ip_address = (
                                address.address
                            )

                            break


                result.append({

                    "name": name,

                    "ip": ip_address,

                    "is_up": interface_stats.isup,

                    "speed": interface_stats.speed

                })


        except Exception as e:

            print(
                "[Sentinel] Interface error:",
                e
            )


        return result


    # ======================================================
    # CLEAN DOMAIN
    # ======================================================

    def clean_domain(self, domain):

        if domain is None:

            return None


        try:

            if isinstance(domain, bytes):

                domain = domain.decode(
                    "utf-8",
                    errors="ignore"
                )


            domain = str(domain)

            domain = domain.strip()

            domain = domain.rstrip(".")

            domain = domain.lower()


            if not domain:

                return None


            return domain

        except Exception:

            return None


    # ======================================================
    # DNS PROCESSING
    # ======================================================

    def process_dns(self, packet):

        try:

            if not packet.haslayer(DNS):

                return


            dns = packet[DNS]


            # =================================================
            # DNS QUERY
            # =================================================

            if (
                dns.qr == 0
                and
                dns.qd is not None
            ):

                try:

                    domain = self.clean_domain(
                        dns.qd.qname
                    )


                    if domain:

                        query_id = int(
                            dns.id
                        )


                        with self.pending_dns_lock:

                            self.pending_dns[
                                query_id
                            ] = domain

                except Exception:

                    pass


            # =================================================
            # DNS RESPONSE
            # =================================================

            elif dns.qr == 1:

                query_domain = None


                # -------------------------------------------------
                # Get original query
                # -------------------------------------------------

                try:

                    query_id = int(
                        dns.id
                    )


                    with self.pending_dns_lock:

                        query_domain = (
                            self.pending_dns.get(
                                query_id
                            )
                        )

                except Exception:

                    pass


                # -------------------------------------------------
                # Parse DNS answers
                # -------------------------------------------------

                answer = dns.an


                while answer is not None:

                    try:

                        rrname = self.clean_domain(
                            answer.rrname
                        )


                        domain = (
                            rrname
                            or
                            query_domain
                        )


                        # -----------------------------------------
                        # IPv4 A record
                        # -----------------------------------------

                        # -------------------------------------------------
                        # IPv4 A record
                        # -------------------------------------------------

                        if answer.type == 1:

                            ip_address = str(
                                answer.rdata
                            )

                            if domain:

                                self.store_dns_mapping(
                                    ip_address,
                                    domain
                                )

                                print(
                                    "[Sentinel] DNS: "
                                    f"{domain} -> "
                                    f"{ip_address}"
                                )


                        # -------------------------------------------------
                        # IPv6 AAAA record
                        # -------------------------------------------------

                        elif answer.type == 28:

                            ip_address = str(
                                answer.rdata
                            )

                            if domain:

                                self.store_dns_mapping(
                                    ip_address,
                                    domain
                                )

                                print(
                                    "[Sentinel] DNS: "
                                    f"{domain} -> "
                                    f"{ip_address}"
                                )

                    except Exception:

                        pass


                    # -------------------------------------------------
                    # Next answer
                    # -------------------------------------------------

                    try:

                        answer = answer.payload

                        if not isinstance(
                            answer,
                            DNSRR
                        ):

                            break

                    except Exception:

                        break


                # -------------------------------------------------
                # Remove pending query
                # -------------------------------------------------

                try:

                    with self.pending_dns_lock:

                        self.pending_dns.pop(
                            int(dns.id),
                            None
                        )

                except Exception:

                    pass


        except Exception as e:

            print(
                "[Sentinel] DNS processing error:",
                e
            )


    # ======================================================
    # STORE DNS MAPPING
    # ======================================================

    def store_dns_mapping(
        self,
        ip_address,
        domain
    ):

        with self.dns_lock:

            self.dns_cache[
                ip_address
            ] = domain


        # Update existing traffic

        self.update_existing_domain(
            ip_address,
            domain
        )

        # DNS replies may arrive after the traffic record was created.
        # Update the per-device records too.
        self.update_existing_device_domain(
            ip_address,
            domain
        )


    # ======================================================
    # GET DOMAIN FROM DNS CACHE
    # ======================================================

    def get_dns_domain(self, ip_address):

        with self.dns_lock:

            return self.dns_cache.get(
                ip_address
            )


    # ======================================================
    # TLS SNI PARSER
    # ======================================================

    def extract_tls_sni(self, packet):
        """
        Extract TLS Server Name Indication (SNI).

        TLS ClientHello messages may be split across multiple
        TCP packets, so payload data is buffered per connection.
        """

        try:

            if not packet.haslayer(TCP):
                return None

            tcp = packet[TCP]

            payload = bytes(tcp.payload)

            if not payload:
                return None

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

            source_port = int(tcp.sport)
            destination_port = int(tcp.dport)

            # --------------------------------------------------
            # Connection identifier
            # --------------------------------------------------

            connection_key = (
                source_ip,
                destination_ip,
                source_port,
                destination_port
            )

            # --------------------------------------------------
            # Add payload to connection buffer
            # --------------------------------------------------

            with self.tls_buffers_lock:

                existing = self.tls_buffers.get(
                    connection_key,
                    b""
                )

                combined = existing + payload

                # Prevent unlimited memory growth.
                if len(combined) > self.tls_buffer_max:

                    combined = combined[
                        -self.tls_buffer_max:
                    ]

                self.tls_buffers[
                    connection_key
                ] = combined

                payload = combined

            # --------------------------------------------------
            # Need at least a TLS record header
            # --------------------------------------------------

            if len(payload) < 5:
                return None

            # --------------------------------------------------
            # TLS record
            # --------------------------------------------------

            content_type = payload[0]

            # TLS Handshake
            if content_type != 0x16:
                return None

            record_length = int.from_bytes(
                payload[3:5],
                "big"
            )

            total_record_length = (
                5 + record_length
            )

            # ClientHello not complete yet.
            if len(payload) < total_record_length:
                return None

            handshake = payload[5:total_record_length]

            if len(handshake) < 4:
                return None

            # --------------------------------------------------
            # ClientHello
            # --------------------------------------------------

            handshake_type = handshake[0]

            if handshake_type != 0x01:
                return None

            hello_length = int.from_bytes(
                handshake[1:4],
                "big"
            )

            if len(handshake) < (
                4 + hello_length
            ):
                return None

            hello = handshake[
                4:
                4 + hello_length
            ]

            position = 0

            # --------------------------------------------------
            # TLS version
            # --------------------------------------------------

            if len(hello) < 2:
                return None

            position += 2

            # --------------------------------------------------
            # Random
            # --------------------------------------------------

            if len(hello) < (
                position + 32
            ):
                return None

            position += 32

            # --------------------------------------------------
            # Session ID
            # --------------------------------------------------

            if len(hello) < (
                position + 1
            ):
                return None

            session_id_length = hello[
                position
            ]

            position += 1

            if len(hello) < (
                position + session_id_length
            ):
                return None

            position += session_id_length

            # --------------------------------------------------
            # Cipher suites
            # --------------------------------------------------

            if len(hello) < (
                position + 2
            ):
                return None

            cipher_length = int.from_bytes(
                hello[
                    position:
                    position + 2
                ],
                "big"
            )

            position += 2

            if len(hello) < (
                position + cipher_length
            ):
                return None

            position += cipher_length

            # --------------------------------------------------
            # Compression methods
            # --------------------------------------------------

            if len(hello) < (
                position + 1
            ):
                return None

            compression_length = hello[
                position
            ]

            position += 1

            if len(hello) < (
                position + compression_length
            ):
                return None

            position += compression_length

            # --------------------------------------------------
            # Extensions
            # --------------------------------------------------

            if len(hello) < (
                position + 2
            ):
                return None

            extensions_length = int.from_bytes(
                hello[
                    position:
                    position + 2
                ],
                "big"
            )

            position += 2

            extensions_end = min(
                position + extensions_length,
                len(hello)
            )

            # --------------------------------------------------
            # Search extensions
            # --------------------------------------------------

            while (
                position + 4
                <=
                extensions_end
            ):

                extension_type = int.from_bytes(
                    hello[
                        position:
                        position + 2
                    ],
                    "big"
                )

                extension_length = int.from_bytes(
                    hello[
                        position + 2:
                        position + 4
                    ],
                    "big"
                )

                position += 4

                extension_data_end = (
                    position +
                    extension_length
                )

                if extension_data_end > extensions_end:
                    break

                # --------------------------------------------------
                # Server Name extension
                # --------------------------------------------------

                if extension_type == 0x0000:

                    extension_data = hello[
                        position:
                        extension_data_end
                    ]

                    if len(extension_data) < 5:
                        return None

                    list_length = int.from_bytes(
                        extension_data[
                            0:2
                        ],
                        "big"
                    )

                    list_position = 2

                    list_end = min(
                        2 + list_length,
                        len(extension_data)
                    )

                    while (
                        list_position + 3
                        <=
                        list_end
                    ):

                        name_type = (
                            extension_data[
                                list_position
                            ]
                        )

                        name_length = int.from_bytes(
                            extension_data[
                                list_position + 1:
                                list_position + 3
                            ],
                            "big"
                        )

                        list_position += 3

                        if (
                            list_position +
                            name_length
                            >
                            list_end
                        ):
                            break

                        if name_type == 0:

                            hostname_bytes = (
                                extension_data[
                                    list_position:
                                    list_position +
                                    name_length
                                ]
                            )

                            hostname = (
                                hostname_bytes
                                .decode(
                                    "utf-8",
                                    errors="ignore"
                                )
                            )

                            hostname = (
                                self.clean_domain(
                                    hostname
                                )
                            )

                            if hostname:

                                # SNI successfully found.
                                with self.tls_buffers_lock:
                                    self.tls_buffers.pop(
                                        connection_key,
                                        None
                                    )

                                return hostname

                        list_position += name_length

                position = extension_data_end

            # Keep buffer because ClientHello may
            # continue in another TCP packet.
            return None

        except Exception:
            return None

    # ======================================================
    # PROCESS PACKET
    # ======================================================

    def process_packet(self, packet):

        try:

            # ------------------------------------------------
            # IPv4 / IPv6
            # ------------------------------------------------

            if packet.haslayer(IP):

                ip_layer = packet[IP]

                source_ip = ip_layer.src

                destination_ip = ip_layer.dst

                ip_version = 4


            elif packet.haslayer(IPv6):

                ip_layer = packet[IPv6]

                source_ip = ip_layer.src

                destination_ip = ip_layer.dst

                ip_version = 6


            else:

                return


            # ------------------------------------------------
            # Packet count
            # ------------------------------------------------

            with self.packet_lock:

                self.packet_count += 1


            # ------------------------------------------------
            # DNS
            # ------------------------------------------------

            if packet.haslayer(DNS):

                self.process_dns(
                    packet
                )


            # ------------------------------------------------
            # Ignore localhost
            # ------------------------------------------------

            if (
                source_ip.startswith("127.")
                or
                destination_ip.startswith("127.")
            ):

                return


            # ------------------------------------------------
            # Determine direction
            # ------------------------------------------------

            if source_ip in self.local_ips:

                direction = "OUT"

                remote_ip = (
                    destination_ip
                )

            elif destination_ip in self.local_ips or destination_ip == "10.50.0.1":

                direction = "IN"

                remote_ip = (
                    source_ip
                )

            else:

                return


            # TEMPORARY gateway SYN diagnostic
            if (
                destination_ip == "10.50.0.1"
                and packet.haslayer(TCP)
                and (int(packet[TCP].flags) & 0x02)
                and not (int(packet[TCP].flags) & 0x10)
            ):
                print(
                    "[Sentinel DEBUG] Gateway SYN reached process_packet: "
                    f"{source_ip}:{packet[TCP].sport} -> "
                    f"{destination_ip}:{packet[TCP].dport}"
                )

            # ------------------------------------------------
            # ATTACK DETECTION
            # ------------------------------------------------
            #
            # Only inspect INCOMING traffic.
            #
            # This is important because Sentinel should
            # analyze remote hosts attacking the local
            # system/network, not treat our own outgoing
            # connections as attacks.
            # ------------------------------------------------



            # ------------------------------------------------
            # Protocol
            # ------------------------------------------------

            port = 0


            if packet.haslayer(TCP):

                protocol = "TCP"


                try:

                    if direction == "OUT":

                        port = int(
                            packet[TCP].dport
                        )

                    else:

                        port = int(
                            packet[TCP].sport
                        )

                except Exception:

                    port = 0


            elif packet.haslayer(UDP):

                protocol = "UDP"


                try:

                    if direction == "OUT":

                        port = int(
                            packet[UDP].dport
                        )

                    else:

                        port = int(
                            packet[UDP].sport
                        )

                except Exception:

                    port = 0


            elif packet.haslayer(ICMP):

                protocol = "ICMP"

                port = 0


            else:

                protocol = str(
                    ip_layer.proto
                )


            # ------------------------------------------------
            # Domain from DNS
            # ------------------------------------------------

            domain = (
                self.get_dns_domain(
                    remote_ip
                )
            )


            # ------------------------------------------------
            # TLS SNI
            # ------------------------------------------------

            sni_domain = self.extract_tls_sni(packet)

            if sni_domain:

                domain = sni_domain

                self.store_dns_mapping(
                    remote_ip,
                    sni_domain
                )

                print(
                    "[Sentinel] TLS SNI: "
                    f"{sni_domain} -> "
                    f"{remote_ip}"
                )


            # ------------------------------------------------
            # Final fallback
            # ------------------------------------------------

            if not domain:

                domain = (
                    "Unknown / No DNS"
                )


            # ------------------------------------------------
            # Flow key
            # ------------------------------------------------

            flow_key = (

                remote_ip,

                protocol,

                port

            )


            packet_size = len(
                packet
            )

            # ------------------------------------------------
            # Per-device traffic
            # ------------------------------------------------

            self.process_device_packet(
                source_ip,
                destination_ip,
                protocol,
                port,
                packet_size,
                direction
            )


            now = time.time()


            # ------------------------------------------------
            # Store traffic
            # ------------------------------------------------

            with self.traffic_lock:

                if flow_key not in self.traffic:

                    self.traffic[
                        flow_key
                    ] = {

                        "domain": domain,

                        "ip": remote_ip,

                        "protocol": protocol,

                        "port": port,

                        "packets": 0,

                        "bytes": 0,

                        "direction": direction,

                        "last_seen": now

                    }


                flow = self.traffic[
                    flow_key
                ]


                flow["packets"] += 1

                flow["bytes"] += packet_size

                flow["direction"] = direction

                flow["last_seen"] = now


                # ------------------------------------------------
                # Upgrade domain
                # ------------------------------------------------

                if (
                    domain !=
                    "Unknown / No DNS"
                ):

                    flow["domain"] = domain


        except Exception as e:

            print(
                "[Sentinel] Packet processing error:",
                e
            )


    # ======================================================
    # PACKET SNIFFER
    # ======================================================

    # ======================================================
    # UPDATE EXISTING TRAFFIC DOMAIN
    # ======================================================

    def update_existing_domain(
        self,
        ip_address,
        domain
    ):

        if not ip_address or not domain:
            return

        domain = str(domain).strip()

        if not domain:
            return

        updated = 0

        with self.traffic_lock:

            for flow in self.traffic.values():

                # ------------------------------------------
                # Check all possible IP fields
                # ------------------------------------------

                flow_ip = flow.get("ip")
                remote_ip = flow.get("remote_ip")
                destination_ip = flow.get("destination_ip")
                source_ip = flow.get("source_ip")

                matched = (
                    flow_ip == ip_address
                    or remote_ip == ip_address
                    or destination_ip == ip_address
                    or source_ip == ip_address
                )

                if not matched:
                    continue

                # ------------------------------------------
                # Update domain
                # ------------------------------------------

                flow["domain"] = domain

                # Keep these fields synchronized if present
                if "remote_ip" in flow:
                    flow["remote_ip"] = ip_address

                if "destination_ip" in flow:
                    flow["destination_ip"] = ip_address

                updated += 1

        if updated:

            print(
                "[Sentinel] Domain mapped: "
                f"{domain} -> {ip_address} "
                f"({updated} flow(s))"
            )


    # ======================================================
    # PACKET SNIFFER
    # ======================================================
    

    def device_packet_worker(self):

        if not SCAPY_AVAILABLE:
            return

        try:

            print(
                "[Sentinel] Device packet monitoring "
                "started on enp2s0."
            )

            sniff(
                iface=self.lan_interface,
                filter="ip",
                prn=self.process_device_packet_capture,
                store=False
            )

        except Exception as e:

            print(
                "[Sentinel] Device packet sniffer error:",
                e
            )


    def process_device_packet_capture(self, packet):

        try:

            if not packet.haslayer(IP):
                return

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

            # --------------------------------------------------
            # DNS packets
            # --------------------------------------------------

            if packet.haslayer(DNS):

                self.process_dns(packet)

                return

            # --------------------------------------------------
            # Ignore gateway-to-gateway/local traffic
            # --------------------------------------------------

            if (
                not source_ip.startswith(self.lan_subnet)
                and
                not destination_ip.startswith(self.lan_subnet)
            ):
                return

            # --------------------------------------------------
            # Identify device
            # --------------------------------------------------

            if source_ip.startswith(self.lan_subnet):

                device_ip = source_ip
                direction = "OUT"
                remote_ip = destination_ip

            elif destination_ip.startswith(self.lan_subnet):

                device_ip = destination_ip
                direction = "IN"
                remote_ip = source_ip

            else:

                return

            # Allow gateway-bound TCP SYN packets through to attack detection.
            # Continue excluding other gateway-local traffic.
            if device_ip == "10.50.0.1" and not (
                packet.haslayer(TCP)
                and (int(packet[TCP].flags) & 0x02)
                and not (int(packet[TCP].flags) & 0x10)
                and destination_ip == "10.50.0.1"
            ):
                return

            # --------------------------------------------------
            # Protocol
            # --------------------------------------------------

            protocol = "IP"
            port = 0

            if packet.haslayer(TCP):

                protocol = "TCP"

                if direction == "OUT":
                    port = int(packet[TCP].dport)
                else:
                    port = int(packet[TCP].sport)

            elif packet.haslayer(UDP):

                protocol = "UDP"

                if direction == "OUT":
                    port = int(packet[UDP].dport)
                else:
                    port = int(packet[UDP].sport)

            elif packet.haslayer(ICMP):

                protocol = "ICMP"

            # --------------------------------------------------
            # ATTACK DETECTION: incoming TCP SYNs to LAN clients
            # --------------------------------------------------

            if (
                (direction == "IN" or destination_ip == "10.50.0.1")
                and packet.haslayer(TCP)
                and (int(packet[TCP].flags) & 0x02)
                and not (int(packet[TCP].flags) & 0x10)
            ):
                attack = attack_detector.inspect_packet(packet)

                if attack:
                    print(
                        "[Sentinel SECURITY] "
                        f"{attack['type']} detected | "
                        f"Source: {attack['source_ip']} | "
                        f"Destination: {attack['destination_ip']} | "
                        f"Port: {attack['destination_port']}"
                    )

            # --------------------------------------------------
            # Domain from DNS cache
            # --------------------------------------------------

            domain = self.get_dns_domain(remote_ip)

            # --------------------------------------------------
            # TLS SNI
            # --------------------------------------------------

            if packet.haslayer(TCP):

                sni = self.extract_tls_sni(packet)

                if sni:

                    domain = sni

                    self.store_dns_mapping(
                        remote_ip,
                        sni
                    )

                    print(
                        "[Sentinel] Device TLS SNI: "
                        f"{sni} -> {remote_ip}"
                    )

            # --------------------------------------------------
            # Final fallback
            # --------------------------------------------------

            if not domain:

                domain = "Unknown / No DNS"

            # --------------------------------------------------
            # Store traffic
            # --------------------------------------------------

            packet_size = len(packet)

            with self.device_traffic_lock:

                if device_ip not in self.device_traffic:

                    device_info = (
                        self.get_device_snapshot()
                        .get(device_ip, {})
                    )

                    self.device_traffic[device_ip] = {

                        "hostname":
                            device_info.get(
                                "hostname",
                                device_ip
                            ),

                        "ip":
                            device_ip,

                        "mac":
                            device_info.get(
                                "mac",
                                "Unknown"
                            ),

                        "state":
                            device_info.get(
                                "state",
                                "UNKNOWN"
                            ),

                        "packets":
                            0,

                        "bytes":
                            0,

                        "top_traffic":
                            {},

                        "last_seen":
                            time.time()

                    }

                record = self.device_traffic[
                    device_ip
                ]

                record["packets"] += 1

                record["bytes"] += packet_size

                record["last_seen"] = time.time()

                # --------------------------------------------------
                # Traffic key
                # --------------------------------------------------

                traffic_key = (
                    remote_ip,
                    protocol,
                    port
                )

                if traffic_key not in record["top_traffic"]:

                    record["top_traffic"][
                        traffic_key
                    ] = {

                        "ip":
                            remote_ip,

                        "protocol":
                            protocol,

                        "port":
                            port,

                        "packets":
                            0,

                        "bytes":
                            0,

                        "domain":
                            domain

                    }

                traffic = record[
                    "top_traffic"
                ][traffic_key]

                traffic["packets"] += 1

                traffic["bytes"] += packet_size

                if domain != "Unknown / No DNS":

                    traffic["domain"] = domain

        except Exception as e:

            print(
                "[Sentinel] Device packet capture error:",
                e
            )
    
    def packet_sniffer_worker(self):

        if not SCAPY_AVAILABLE:

            print(
                "[Sentinel] Scapy is not available."
            )

            self.sniffer_running = False

            return


        try:

            # ------------------------------------------------
            # Automatically select the active capture
            # interface.
            #
            # Prefer CloudflareWARP when WARP is connected.
            # Otherwise fall back to the normal Wi-Fi
            # interface.
            # ------------------------------------------------

            available_interfaces = psutil.net_if_addrs()

            if "CloudflareWARP" in available_interfaces:

                capture_interface = "CloudflareWARP"

            elif "wlp3s0" in available_interfaces:

                capture_interface = "wlp3s0"

            else:

                print(
                    "[Sentinel] No supported network "
                    "interface found."
                )

                self.sniffer_running = False

                return


            print(
                "[Sentinel] Listening on interface: "
                f"{capture_interface}"
            )


            sniff(

                iface=capture_interface,

                filter="ip",

                prn=self.process_packet,

                store=False

            )


        except Exception as e:

            print(
                "[Sentinel] Packet sniffer error:",
                e
            )


        finally:

            self.sniffer_running = False

    # ======================================================
    # DNS SNIFFER
    # ======================================================

    def dns_sniffer_worker(self):

        if not SCAPY_AVAILABLE:

            return


        try:

            print(
                "[Sentinel] DNS monitoring started "
                "on wlp3s0 + enp2s0+ lo."
            )


            sniff(

                iface=[
                    "wlp3s0",
                    "enp2s0",
                    "lo"
                ],

                filter=(
                    "udp port 53 or "
                    "tcp port 53"
                ),

                prn=self.process_dns,

                store=False

            )


        except Exception as e:

            print(
                "[Sentinel] DNS sniffer error:",
                e
            )


    # ======================================================
    # START PACKET MONITORING
    # ======================================================

    def start_packet_monitoring(self):

        if self.sniffer_running:

            return


        if not SCAPY_AVAILABLE:

            print(
                "[Sentinel] Scapy is not installed."
            )

            return


        self.sniffer_running = True


        # --------------------------------------------------
        # Main packet sniffer
        # --------------------------------------------------

        self.sniffer_thread = (
            threading.Thread(
                target=self.packet_sniffer_worker,
                daemon=True
            )
        )


        self.sniffer_thread.start()

        self.device_sniffer_thread = threading.Thread(
            target=self.device_packet_worker,
            daemon=True
        )

        self.device_sniffer_thread.start()


        # --------------------------------------------------
        # DNS sniffer
        # --------------------------------------------------

        self.dns_thread = (
            threading.Thread(
                target=self.dns_sniffer_worker,
                daemon=True
            )
        )


        self.dns_thread.start()


        print(
            "[Sentinel] Per-device traffic monitoring enabled "
            f"on {self.lan_interface} ({self.lan_subnet}0/24)."
        )

        print(
            "[Sentinel] Packet monitoring started."
        )


        # ======================================================
    # PER-DEVICE TRAFFIC
    # ======================================================

    # ======================================================
    # PER-DEVICE TRAFFIC
    # ======================================================

    def get_device_snapshot(self):

        """
        Return cached device information.

        Device discovery is refreshed every few seconds instead of once
        for every captured packet. This keeps the monitor lightweight.
        """

        now = time.time()

        with self.device_cache_lock:

            if (
                now - self.device_cache_time
                < self.device_cache_interval
            ):

                return dict(
                    self.device_cache
                )

        try:

            devices = device_scanner.scan_devices()

            snapshot = {}

            for device in devices:

                ip = device.get(
                    "ip"
                )

                if not ip:
                    continue

                snapshot[ip] = {

                    "hostname":
                        device.get(
                            "hostname",
                            ip
                        ),

                    "mac":
                        device.get(
                            "mac",
                            "Unknown"
                        ),

                    "state":
                        device.get(
                            "state",
                            "UNKNOWN"
                        )

                }

            with self.device_cache_lock:

                self.device_cache = snapshot

                self.device_cache_time = now

            return dict(
                snapshot
            )

        except Exception as e:

            print(
                "[Sentinel] Device scan error:",
                e
            )

            with self.device_cache_lock:

                return dict(
                    self.device_cache
                )


    def update_existing_device_domain(
        self,
        ip_address,
        domain
    ):

        """
        Update existing per-device traffic records when a DNS
        response or TLS SNI is learned after packet capture.
        """

        if not domain:
            return

        with self.device_traffic_lock:

            for record in self.device_traffic.values():

                traffic = record.get(
                    "top_traffic",
                    {}
                )

                # Current records are keyed by
                # (remote IP, protocol, port).
                for item in traffic.values():

                    if (
                        item.get("ip")
                        ==
                        ip_address
                    ):

                        item["domain"] = domain

                # Also update global traffic records.
        with self.traffic_lock:

            for flow in self.traffic.values():

                if (
                    flow.get("ip")
                    ==
                    ip_address
                ):

                    flow["domain"] = domain


    def process_device_packet(
        self,
        source_ip,
        destination_ip,
        protocol,
        port,
        packet_size,
        direction
    ):

        """
        Attribute forwarded LAN traffic to the connected client.

        The Sentinel gateway is 10.50.0.1, while DHCP clients use
        10.50.0.x. We therefore identify the client directly from the
        packet's LAN-side address instead of depending on a successful
        device scan.
        """

        try:

            # --------------------------------------------------
            # Identify the connected LAN device
            # --------------------------------------------------

            if source_ip.startswith(
                self.lan_subnet
            ):

                device_ip = source_ip

                device_direction = "OUT"

            elif destination_ip.startswith(
                self.lan_subnet
            ):

                device_ip = destination_ip

                device_direction = "IN"

            else:

                return


            # Never count the Sentinel gateway itself.

            if device_ip == "10.50.0.1":

                return


            # --------------------------------------------------
            # Get hostname / MAC from cached discovery
            # --------------------------------------------------

            device_map = (
                self.get_device_snapshot()
            )

            device_info = device_map.get(
                device_ip,
                {}
            )


            hostname = device_info.get(
                "hostname",
                device_ip
            )

            mac = device_info.get(
                "mac",
                "Unknown"
            )

            state = device_info.get(
                "state",
                "UNKNOWN"
            )


            # --------------------------------------------------
            # Remote endpoint
            # --------------------------------------------------

            if device_direction == "OUT":

                remote_ip = destination_ip

            else:

                remote_ip = source_ip


            # --------------------------------------------------
            # Domain
            # --------------------------------------------------

            domain = self.get_dns_domain(
                remote_ip
            )

            if not domain:

                domain = "Unknown / No DNS"


            # --------------------------------------------------
            # Store device statistics
            # --------------------------------------------------

            with self.device_traffic_lock:

                if device_ip not in self.device_traffic:

                    self.device_traffic[
                        device_ip
                    ] = {

                        "hostname":
                            hostname,

                        "ip":
                            device_ip,

                        "mac":
                            mac,

                        "state":
                            state,

                        "packets":
                            0,

                        "bytes":
                            0,

                        "top_traffic":
                            {},

                        "last_seen":
                            time.time()

                    }


                record = self.device_traffic[
                    device_ip
                ]


                # Keep identity information fresh.

                if hostname:

                    record["hostname"] = (
                        hostname
                    )

                if mac:

                    record["mac"] = mac

                if state:

                    record["state"] = state


                # --------------------------------------------------
                # Count every packet
                # --------------------------------------------------

                record["packets"] += 1

                record["bytes"] += (
                    packet_size
                )

                record["last_seen"] = (
                    time.time()
                )


                # --------------------------------------------------
                # Track remote traffic
                # --------------------------------------------------

                traffic_key = (

                    remote_ip,

                    str(protocol),

                    int(port or 0)

                )


                if traffic_key not in (
                    record["top_traffic"]
                ):

                    record["top_traffic"][
                        traffic_key
                    ] = {

                        "ip":
                            remote_ip,

                        "protocol":
                            str(protocol),

                        "port":
                            int(port or 0),

                        "packets":
                            0,

                        "bytes":
                            0,

                        "domain":
                            domain

                    }


                traffic = record[
                    "top_traffic"
                ][traffic_key]


                traffic["packets"] += 1

                traffic["bytes"] += (
                    packet_size
                )


                if (
                    domain
                    !=
                    "Unknown / No DNS"
                ):

                    traffic["domain"] = (
                        domain
                    )


        except Exception as e:

            print(
                "[Sentinel] Device traffic error:",
                e
            )


    def device_traffic_summary(self):

        """
        Return all currently discovered LAN devices plus any client
        observed directly by the packet sniffer.
        """

        device_map = (
            self.get_device_snapshot()
        )

        with self.device_traffic_lock:

            result = []

            all_ips = set(
                device_map.keys()
            )

            all_ips.update(
                self.device_traffic.keys()
            )


            for ip in all_ips:

                if (
                    not ip
                    or
                    ip == "10.50.0.1"
                ):

                    continue


                device = device_map.get(
                    ip,
                    {}
                )

                traffic = (
                    self.device_traffic.get(
                        ip,
                        {}
                    )
                )


                top_traffic = list(
                    traffic.get(
                        "top_traffic",
                        {}
                    ).values()
                )


                top_traffic.sort(
                    key=lambda item:
                        item.get(
                            "packets",
                            0
                        ),
                    reverse=True
                )


                top = (

                    dict(
                        top_traffic[0]
                    )

                    if top_traffic

                    else None

                )


                result.append({

                    "hostname":
                        device.get(
                            "hostname",
                            traffic.get(
                                "hostname",
                                ip
                            )
                        ),

                    "ip":
                        ip,

                    "mac":
                        device.get(
                            "mac",
                            traffic.get(
                                "mac",
                                "Unknown"
                            )
                        ),

                    "state":
                        device.get(
                            "state",
                            traffic.get(
                                "state",
                                "UNKNOWN"
                            )
                        ),

                    "packets":
                        traffic.get(
                            "packets",
                            0
                        ),

                    "bytes":
                        traffic.get(
                            "bytes",
                            0
                        ),

                    "bytes_formatted":
                        self.format_bytes(
                            traffic.get(
                                "bytes",
                                0
                            )
                        ),

                    "top_traffic":
                        top

                })


        result.sort(
            key=lambda item:
                item.get(
                    "packets",
                    0
                ),
            reverse=True
        )


        return result


        # ======================================================
    # TOP TRAFFIC
    # ======================================================

    def top_traffic(self):

        """
        Return top network traffic.

        Domain resolution is obtained from:
        1. Main DNS cache
        2. Per-device traffic records
        3. Existing global traffic record

        This allows the global Top Network Traffic table
        to display domains learned by the LAN sniffer/TLS SNI
        even when the original global packet was captured
        before the DNS/SNI information was available.
        """

        with self.traffic_lock:

            traffic_list = []

            for flow in self.traffic.values():

                item = dict(flow)

                remote_ip = item.get(
                    "ip"
                )

                current_domain = item.get(
                    "domain"
                )

                # --------------------------------------------------
                # 1. Try DNS cache
                # --------------------------------------------------

                # --------------------------------------------------
                # Always check the latest DNS cache
                # --------------------------------------------------

                if remote_ip:

                    cached_domain = (
                        self.get_dns_domain(
                            remote_ip
                        )
                    )

                    if cached_domain:

                        current_domain = (
                            cached_domain
                        )

                # --------------------------------------------------
                # 2. Search per-device traffic
                #
                # The LAN sniffer often learns the domain through
                # TLS SNI even when the main Wi-Fi sniffer does not.
                # --------------------------------------------------

                if (
                    remote_ip
                    and
                    (
                        not current_domain
                        or
                        current_domain == "Unknown / No DNS"
                    )
                ):

                    try:

                        with self.device_traffic_lock:

                            for device_record in (
                                self.device_traffic.values()
                            ):

                                device_flows = (
                                    device_record.get(
                                        "top_traffic",
                                        {}
                                    )
                                )

                                for device_flow in (
                                    device_flows.values()
                                ):

                                    if (
                                        device_flow.get("ip")
                                        ==
                                        remote_ip
                                    ):

                                        device_domain = (
                                            device_flow.get(
                                                "domain"
                                            )
                                        )

                                        if (
                                            device_domain
                                            and
                                            device_domain
                                            !=
                                            "Unknown / No DNS"
                                        ):

                                            current_domain = (
                                                device_domain
                                            )

                                            break

                                if (
                                    current_domain
                                    and
                                    current_domain
                                    !=
                                    "Unknown / No DNS"
                                ):

                                    break

                    except Exception as e:

                        print(
                            "[Sentinel] Global domain lookup error:",
                            e
                        )

                # --------------------------------------------------
                # 3. Final fallback
                # --------------------------------------------------

                if not current_domain:

                    current_domain = (
                        "Unknown / No DNS"
                    )

                item["domain"] = (
                    current_domain
                )

                # --------------------------------------------------
                # Formatted bytes
                # --------------------------------------------------

                item["data"] = (
                    self.format_bytes(
                        item.get(
                            "bytes",
                            0
                        )
                    )
                )

                traffic_list.append(
                    item
                )

        # --------------------------------------------------
        # Sort by packet count
        # --------------------------------------------------

        traffic_list.sort(
            key=lambda item: (
                1 if item.get("domain") in (
                    None,
                    "",
                    "Unknown / No DNS",
                    "IP-only / no DNS name"
                ) else 0,
                -item.get("packets", 0)
            )
        )

        # --------------------------------------------------
        # Return top 10
        # --------------------------------------------------

        return traffic_list[:10]

    


    # ======================================================
    # FORMAT BYTES
    # ======================================================

    def format_bytes(self, value):

        try:

            value = float(
                value
            )

        except Exception:

            return "0 B"


        if value < 1024:

            return (
                f"{int(value)} B"
            )


        if value < (
            1024 * 1024
        ):

            return (
                f"{value / 1024:.2f} KB"
            )


        if value < (
            1024 * 1024 * 1024
        ):

            return (
                f"{value / (1024 * 1024):.2f} MB"
            )


        return (
            f"{value / (1024 * 1024 * 1024):.2f} GB"
        )


    # ======================================================
    # SUMMARY
    # ======================================================

    def summary(self):

        with self.packet_lock:

            packet_count = (
                self.packet_count
            )


        return {

            "cpu": self.cpu(),

            "ram": self.ram(),

            "disk": self.disk(),

            "network":
                self.network_speed(),

            "interfaces":
                self.interfaces(),

            "top_traffic":
                self.top_traffic(),

            "packet_count":
                packet_count

        }


# ==========================================================
# GLOBAL MONITOR INSTANCE
# ==========================================================

monitor = Monitoring()