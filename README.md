# Sentinel Security Scanner

Sentinel Security Scanner is a Python-based penetration testing GUI tool designed for remote web security scanning through Kali Linux over SSH. It centralizes Nmap, Nikto, and Nuclei scanning capabilities, and generates professional PDF reports for both technical teams and executive stakeholders.

## Features

- Remote Nmap scanning via SSH
- Nikto web vulnerability scanning
- Nuclei template-based security testing
- PDF report generation with executive summaries
- Dark professional GUI with live scan progress

## Installation

1. Install Python 3.11 or later.
2. Install the required Python packages:

```bash
pip install paramiko reportlab customtkinter
```

## Usage

1. Run the GUI:

```bash
python gui.py
```

2. Enter the SSH credentials for your Kali Linux host.
3. Enter the target IP or domain to scan.
4. Choose a scan mode: Quick, Full, or Vulnerability.
5. Optionally enable Nikto and Nuclei additional scans.
6. Start scanning and review live progress in the interface.
7. Generate the PDF report after the scan completes.

## Legal Disclaimer

Sentinel Security Scanner is intended for authorized security testing only. Do not use this tool on systems you do not own or have explicit permission to test. Unauthorized scanning and exploitation may violate laws and ethical guidelines. Always obtain prior authorization before performing security assessments.

## Technologies

- Python
- Paramiko
- ReportLab
- CustomTkinter
- Nmap
- Nikto
- Nuclei
