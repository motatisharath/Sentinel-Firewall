from scapy.all import IP, TCP
from backend.attack_detector import attack_detector

detected_blocks = []

def fake_block(ip, attack_type):
    detected_blocks.append({
        "ip": ip,
        "type": attack_type
    })
    print(f"[TEST] Would block {ip} because of {attack_type}")

attack_detector._temporary_block = fake_block

source_ip = "192.0.2.61"
destination_ip = "10.50.0.1"

print("=" * 60)
print("TEST: PORT SCAN")
print("=" * 60)

for port in range(40000, 40012):
    packet = (
        IP(src=source_ip, dst=destination_ip)
        / TCP(sport=45002, dport=port, flags="S")
    )
    result = attack_detector.inspect_packet(packet)

    if result:
        print("[TEST] Detection result:")
        print(result)

print("\n[TEST] Blocking calls:")
print(detected_blocks)

assert any(
    item["ip"] == source_ip and item["type"] == "PORT_SCAN"
    for item in detected_blocks
), "FAIL: Port scan was not detected"

print("\nPASS: Port scan detection triggered.")
