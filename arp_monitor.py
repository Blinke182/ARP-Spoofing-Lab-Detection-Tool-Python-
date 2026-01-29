from scapy.all import sniff, ARP

arp_table = {}

def process_packet(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc

        if ip in arp_table and arp_table[ip] != mac:
            print("[ALERTA] Posible ARP Spoofing detectado")
            print(f"IP: {ip}")
            print(f"MAC original: {arp_table[ip]}")
            print(f"MAC nueva: {mac}\n")
        else:
            arp_table[ip] = mac

def start_monitoring():
    print("[*] Monitoreando tráfico ARP...")
    sniff(filter="arp", store=False, prn=process_packet)

if __name__ == "__main__":
    start_monitoring()
