from collections import defaultdict
from scapy.all import sniff, ARP

mac_ips = defaultdict(set)

def analyze_packet(packet):
    if packet.haslayer(ARP):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_ips[mac].add(ip)

        if len(mac_ips[mac]) > 1:
            print("[ALERTA] MAC duplicada detectada")
            print(f"MAC: {mac}")
            print(f"IPs: {', '.join(mac_ips[mac])}\n")

def start_analysis():
    print("[*] Analizando tráfico ARP...")
    sniff(filter="arp", store=False, prn=analyze_packet)

if __name__ == "__main__":
    start_analysis()
