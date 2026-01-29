from scapy.all import ARP, Ether, srp
import sys

def scan_network(network):
    arp_request = ARP(pdst=network)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    result = srp(packet, timeout=2, verbose=False)[0]

    devices = []
    for sent, received in result:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })

    return devices

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python arp_scanner.py <red>")
        print("Ejemplo: python arp_scanner.py 192.168.1.0/24")
        sys.exit(1)

    network = sys.argv[1]
    devices = scan_network(network)

    print("\nDispositivos detectados:")
    print("-" * 30)
    for device in devices:
        print(f"IP: {device['ip']} \t MAC: {device['mac']}")
