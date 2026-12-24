from scapy.all import IP, TCP

from backend.attack_detector import attack_detector


# ==========================================================
# SAFE TEST MODE
# ==========================================================

detected_blocks = []


def fake_block(ip, attack_type):

    detected_blocks.append({
        "ip": ip,
        "type": attack_type
    })

    print(
        f"[TEST] Would block {ip} "
        f"because of {attack_type}"
    )


attack_detector._temporary_block = fake_block


# ==========================================================
# SYN FLOOD TEST
# ==========================================================

source_ip = "192.0.2.60"
destination_ip = "10.50.0.1"

print()
print("=" * 60)
print("TEST 2: SYN FLOOD")
print("=" * 60)


for _ in range(30):

    packet = (
        IP(
            src=source_ip,
            dst=destination_ip
        )
        /
        TCP(
            sport=45001,
            dport=443,
            flags="S"
        )
    )

    result = attack_detector.inspect_packet(
        packet
    )

    if result:

        print()
        print("[TEST] Detection result:")
        print(result)


# ==========================================================
# RESULT
# ==========================================================

print()
print("=" * 60)
print("SYN FLOOD TEST RESULT")
print("=" * 60)

print(detected_blocks)