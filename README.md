# Network Traffic Analytics Lab

> **Author:** Salman Ahmed  
> **Stack:** Python · Wireshark · Scapy · Splunk · VirtualBox

A home lab that simulates a networked environment, captures traffic with Wireshark, runs Python-based anomaly detection, and ships findings to a Splunk monitoring dashboard.

---

## Architecture

```
VirtualBox Network ──► Wireshark Capture (.pcap)
                              │
                              ▼
                    anomaly_detector.py
                    ├── Brute-force detection
                    ├── Port scan detection
                    ├── SMTP volume analysis
                    └── DNS tunnelling detection
                              │
                              ▼
                    anomaly_report_*.json
                              │
                              ▼
                    splunk_ingest.py ──► Splunk HEC ──► Dashboard
```

## Detection Rules

| Detector | Trigger | Severity |
|---|---|---|
| **Brute Force** | ≥10 SYNs to SSH/FTP/RDP/Telnet from one IP | HIGH |
| **Port Scan** | ≥15 unique destination ports from one IP | HIGH |
| **SMTP Abuse** | ≥50 SMTP connections from one IP | MEDIUM |
| **DNS Tunnel** | DNS query name >80 characters | MEDIUM |

## Setup

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run anomaly detection against a PCAP file
```bash
python anomaly_detector.py capture.pcap
```

### 3. Run in demo mode (no PCAP needed)
```bash
python anomaly_detector.py
```

### 4. Ship findings to Splunk
```bash
export SPLUNK_HOST=your-splunk-host
export SPLUNK_PORT=8088
export SPLUNK_TOKEN=your-hec-token
python splunk_ingest.py anomaly_report_20260115_143022.json
```

## Lab Environment

The lab was built using **VirtualBox** with:
- **Kali Linux** VM as the attacker
- **Ubuntu Server** VM as the target
- Host-only network adapter to isolate traffic
- **Wireshark** on the host to capture all inter-VM traffic

Simulated attacks included SSH brute-force with `hydra`, port scans with `nmap`, and SMTP flooding with `swaks`.

## Splunk Dashboard

After ingestion, the Splunk dashboard visualizes:
- Alert timeline by severity
- Top source IPs by alert count
- Alert category breakdown (pie chart)
- High-volume anomaly table
