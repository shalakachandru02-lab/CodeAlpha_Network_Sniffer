# CodeAlpha_NetworkSniffer

A Python-based network packet sniffer built for the CodeAlpha Cyber Security Internship (Task 1). It captures live network traffic, identifies protocols and common services, and previews packet payloads to demonstrate how data flows across a network — and where encryption does (and doesn't) protect it.

## Overview

This tool uses **Scapy** to capture packets directly off the network interface in real time. For each packet it identifies:
- Source and destination IP address
- Protocol (TCP / UDP / ICMP)
- Source and destination port, mapped to a known service name where possible (e.g., 443 → HTTPS, 53 → DNS)
- A short preview of the packet's payload, when present
- A timestamp of capture

## Features

- Real-time packet capture on the live network interface
- Protocol identification (TCP, UDP, ICMP, and other IP-based protocols)
- Common service/port name lookup (HTTP, HTTPS, DNS, SSH, FTP, etc.)
- Payload preview for readable/text-based content
- Timestamped output for every captured packet

## Requirements

- Python 3.x
- [Scapy](https://scapy.net/)
- **Windows only:** [Npcap](https://npcap.com/) must be installed (with WinPcap API-compatible mode enabled) for raw packet capture to work
- Administrator/root privileges (packet capture requires elevated permissions)

## Installation

```bash
pip install scapy
```

On Windows, install Npcap separately before running the script (see Requirements above).

## Usage

Run from a terminal with administrator/root privileges:

```bash
python network_sniffer.py
```

The script will begin printing captured packets immediately. Generate some traffic (browse a website, etc.) to see live output. Press `Ctrl+C` to stop capturing.

### Sample Output

```
[11:31:12] [TCP - HTTP] 34.223.124.45:80 -> 192.168.43.54:64412
[11:27:44] [TCP - HTTPS] 192.168.43.54:50904 -> 20.42.73.31:443
    Payload preview: E'(OY/Ld-Wj[Lo%s)Rmx...
[11:31:46] [TCP - DNS] 192.168.43.54:49743 -> 192.168.43.1:53
    Payload preview: googlecomA
```

## Key Findings

Testing this sniffer against real traffic surfaced a few concrete, practical security observations:

1. **HTTPS traffic is unreadable by design.** Payload previews for port 443 traffic returned scrambled ciphertext — confirming that TLS encryption is functioning correctly and protecting the actual content from any packet-level inspection.

2. **Plain DNS queries expose domain names in cleartext.** DNS traffic (port 53) showed the actual domain being queried (e.g., `google.com`) in the raw payload. Since standard DNS is unencrypted by default, anyone able to observe network traffic can see which domains a device is resolving — even if the site itself uses HTTPS. This is the practical motivation behind DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT).

3. **Plain HTTP vs HTTPS comparison.** Capturing traffic to an intentionally unencrypted test site (port 80) alongside HTTPS traffic (port 443) made the difference in data exposure directly observable within the same tool.

## Disclaimer

This tool is intended strictly for educational use and for monitoring traffic on networks you own or have explicit authorization to monitor. Capturing network traffic without authorization may violate local laws and organizational policies.

## Author

Built as part of the CodeAlpha Cyber Security Internship.
