# Ward Security Scanner

> Python-based penetration testing GUI for remote security scanning via Kali Linux over SSH.

Ward centralizes Nmap, Nikto, and Nuclei scanning into a modern dark-themed GUI, generating professional PDF reports for technical teams and executive stakeholders.

## Features
- 🔍 Remote Nmap scanning via SSH to Kali Linux
- 🌐 Domain reconnaissance — IP resolution & subdomain enumeration  
- 🐛 Nikto web vulnerability scanning
- ⚡ Nuclei template-based security testing
- 📄 PDF report generation with severity classification (Critical / Medium / Low)
- 🖥️ Dark professional GUI with live scan progress
- 🔌 SSH connection management with status indicator

## Stack
- GUI: Python · customtkinter
- Remote execution: paramiko (SSH)
- Scanning: Nmap · Nikto · Nuclei
- Reports: reportlab (PDF)

## Installation
```bash
pip install paramiko reportlab customtkinter
```

## Usage
```bash
python gui.py
```
1. Enter SSH credentials for your Kali Linux host
2. Enter target IP or domain
3. Choose scan mode: Quick, Full, or Vulnerability
4. Review live progress and generate PDF report

## Legal Disclaimer
For **authorized security testing only**. Do not use on systems you don't own or have explicit permission to test.

## Author
**Sebastian Castillo** — Cybersecurity Engineering (UNAB) · GRC & Data Protection  
[LinkedIn](https://www.linkedin.com/in/sebastian-castillo-lira-b57b1b14a/)
