"""
Network Traffic Anomaly Detector
Author: Salman Ahmed
Description: Reads a Wireshark PCAP capture and detects brute-force login
             attempts, suspicious SMTP activity, and port scan patterns.
             Outputs findings to the terminal and writes a JSON log for Splunk.
"""

import json
import sys
import ipaddress
from collections import defaultdict
from datetime import datetime
from pathlib import Path

try:
    from scapy.all import rdpcap, TCP, UDP, IP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ── Colours ───────────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ── Detection Thresholds ──────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD  = 10   # failed SYN attempts to SSH/FTP/RDP per source
PORT_SCAN_THRESHOLD    = 15   # unique destination ports from one source
SMTP_VOLUME_THRESHOLD  = 50   # SMTP connections from one source
TIME_WINDOW_SECONDS    = 60   # rolling window for rate-based detections

alerts = []

def alert(severity, category, src_ip, description, extra=None):
    colour = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN}.get(severity, CYAN)
    print(f"{colour}[{severity}]{RESET} [{category}] {BOLD}{src_ip}{RESET}: {description}")
    record = {
        "timestamp": datetime.utcnow().isoformat(),
        "severity": severity,
        "category": category,
        "source_ip": src_ip,
        "description": description,
    }
    if extra:
        record.update(extra)
    alerts.append(record)


# ── Detectors ─────────────────────────────────────────────────────────────────

def detect_brute_force(packets):
    """Detect rapid SYN packets to auth ports (SSH:22, FTP:21, RDP:3389, Telnet:23)."""
    AUTH_PORTS = {21, 22, 23, 3389}
    syn_counts = defaultdict(lambda: defaultdict(int))   # src_ip -> dst_port -> count

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            # SYN only (not SYN-ACK)
            if tcp.flags == 0x02 and tcp.dport in AUTH_PORTS:
                src = pkt[IP].src
                syn_counts[src][tcp.dport] += 1

    for src, ports in syn_counts.items():
        for port, count in ports.items():
            if count >= BRUTE_FORCE_THRESHOLD:
                service = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}.get(port, str(port))
                alert("HIGH", "BruteForce", src,
                      f"{count} SYN packets to {service} port {port} — possible brute-force",
                      {"port": port, "service": service, "syn_count": count})


def detect_port_scan(packets):
    """Detect horizontal port scans: one source hitting many ports on a single target."""
    src_to_ports = defaultdict(set)   # src_ip -> set of dst_ports

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            if tcp.flags in (0x02, 0x01):   # SYN or FIN (stealth)
                src = pkt[IP].src
                src_to_ports[src].add(tcp.dport)

    for src, ports in src_to_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alert("HIGH", "PortScan", src,
                  f"Scanned {len(ports)} unique ports — possible port scan",
                  {"unique_ports": len(ports), "sample_ports": sorted(ports)[:10]})


def detect_suspicious_smtp(packets):
    """Flag high-volume SMTP connections — potential spam relay or data exfiltration."""
    smtp_conns = defaultdict(int)   # src_ip -> connection count

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            if tcp.dport in (25, 465, 587) and tcp.flags == 0x02:
                smtp_conns[pkt[IP].src] += 1

    for src, count in smtp_conns.items():
        if count >= SMTP_VOLUME_THRESHOLD:
            alert("MEDIUM", "SMTP-Abuse", src,
                  f"{count} SMTP connection attempts — possible spam relay or exfil",
                  {"smtp_connections": count})


def detect_dns_exfiltration(packets):
    """Detect unusually long DNS query names (potential DNS tunnelling / data exfil)."""
    try:
        from scapy.layers.dns import DNS, DNSQR
    except ImportError:
        return

    for pkt in packets:
        if pkt.haslayer(DNS) and pkt.haslayer(IP):
            dns = pkt[DNS]
            if dns.qr == 0 and pkt.haslayer(DNSQR):
                qname = pkt[DNSQR].qname.decode(errors="ignore")
                if len(qname) > 80:
                    alert("MEDIUM", "DNS-Tunnel", pkt[IP].src,
                          f"Long DNS query ({len(qname)} chars): {qname[:60]}...",
                          {"query_length": len(qname), "query": qname[:100]})


# ── PCAP Reader ───────────────────────────────────────────────────────────────

def analyse_pcap(path: str):
    if not SCAPY_AVAILABLE:
        print(f"{RED}scapy is not installed. Run: pip install scapy{RESET}")
        sys.exit(1)

    print(f"{CYAN}Reading {path}...{RESET}")
    try:
        packets = rdpcap(path)
    except Exception as e:
        print(f"{RED}Failed to read PCAP: {e}{RESET}")
        sys.exit(1)

    print(f"Loaded {len(packets)} packets\n")

    print(f"{BOLD}Running detectors...{RESET}")
    detect_brute_force(packets)
    detect_port_scan(packets)
    detect_suspicious_smtp(packets)
    detect_dns_exfiltration(packets)

    return packets


# ── Demo Mode (no PCAP file) ───────────────────────────────────────────────────

def run_demo():
    """Simulate detections with synthetic data for demonstration."""
    print(f"{YELLOW}[DEMO MODE] Simulating traffic analysis...{RESET}\n")

    demo_events = [
        ("HIGH",   "BruteForce", "192.168.1.105", "47 SYN packets to SSH port 22 — possible brute-force",
         {"port": 22, "syn_count": 47}),
        ("HIGH",   "PortScan",   "10.0.0.44",     "Scanned 32 unique ports — possible port scan",
         {"unique_ports": 32}),
        ("MEDIUM", "SMTP-Abuse", "172.16.8.12",   "78 SMTP connection attempts — possible spam relay",
         {"smtp_connections": 78}),
        ("MEDIUM", "DNS-Tunnel", "192.168.1.200", "Long DNS query (94 chars): aGVsbG8ud29ybGQ.exfil.evil.com...",
         {"query_length": 94}),
    ]
    for sev, cat, src, desc, extra in demo_events:
        alert(sev, cat, src, desc, extra)


# ── Report ─────────────────────────────────────────────────────────────────────

def save_report():
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = f"anomaly_report_{ts}.json"
    with open(path, "w") as f:
        json.dump({"generated": datetime.utcnow().isoformat(), "alerts": alerts}, f, indent=2)

    print(f"\n{BOLD}{'='*55}{RESET}")
    print(f"{BOLD}SUMMARY{RESET}")
    counts = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev in counts:
            colour = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN}[sev]
            print(f"  {colour}{sev:<10}{RESET}: {counts[sev]}")
    print(f"\nTotal alerts : {len(alerts)}")
    print(f"Report saved : {path}")
    return path


# ── Entry Point ────────────────────────────────────────────────────────────────

def main():
    print(f"{BOLD}{CYAN}")
    print("╔══════════════════════════════════════════════════════╗")
    print("║   Network Traffic Anomaly Detector                   ║")
    print("║   Author: Salman Ahmed                               ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(RESET)

    if len(sys.argv) > 1:
        analyse_pcap(sys.argv[1])
    else:
        print(f"Usage: python anomaly_detector.py <capture.pcap>\n")
        run_demo()

    report_path = save_report()
    print(f"\n{CYAN}Ingest into Splunk:{RESET}")
    print(f"  python splunk_ingest.py {report_path}")


if __name__ == "__main__":
    main()
