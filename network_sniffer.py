from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

# A small lookup table mapping common port numbers to their service name
COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3389: "RDP"
}

def get_service_name(port):
    return COMMON_PORTS.get(port, "Unknown")

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = datetime.now().strftime("%H:%M:%S")

        if TCP in packet:
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            service = get_service_name(dport) if get_service_name(dport) != "Unknown" else get_service_name(sport)
            print(f"[{timestamp}] [TCP - {service}] {src_ip}:{sport} -> {dst_ip}:{dport}")

        elif UDP in packet:
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            service = get_service_name(dport) if get_service_name(dport) != "Unknown" else get_service_name(sport)
            print(f"[{timestamp}] [UDP - {service}] {src_ip}:{sport} -> {dst_ip}:{dport}")

        elif ICMP in packet:
            print(f"[{timestamp}] [ICMP] {src_ip} -> {dst_ip}")

        else:
            print(f"[{timestamp}] [Other IP Protocol] {src_ip} -> {dst_ip}")

        # Payload preview: show a small readable snippet of the actual data, if present
        if Raw in packet:
            payload = packet[Raw].load
            try:
                text = payload.decode("utf-8", errors="ignore")
                preview = text[:50].replace("\n", " ").replace("\r", "")
                if preview.strip():
                    print(f"    Payload preview: {preview}")
            except Exception:
                pass

print("Starting packet sniffer... Press Ctrl+C to stop.\n")
sniff(prn=process_packet, store=False)