# 🔐 Network Port Scanner & Vulnerability Reporter

A Python-based network port scanner that detects open ports, identifies
running services, grabs banners, flags security risks, and generates
a professional HTML report.

## 🛠️ Built With
- Python 3.13
- socket — for network connections
- argparse — for CLI interface
- datetime & time — for timestamps and duration

## ✨ Features
- Scans a target IP or hostname for open ports
- Detects service names (SSH, HTTP, FTP, etc.)
- Grabs banners to identify software versions
- Flags risk levels — HIGH / MEDIUM / LOW
- Generates a clean HTML report with color-coded results
- Input validation and error handling
- Real-time progress bar

## 🚀 How to Run

```bash
python scanner.py --target scanme.nmap.org --start 1 --end 100
```

## 📊 Sample Output

✅ Target resolved: scanme.nmap.org → 45.33.32.156
[OPEN] Port 22 — SSH

Banner : No banner

Risk   : 🟡 MEDIUM

Reason : SSH can be brute forced if weak password
[OPEN] Port 80 — HTTP

Banner : HTTP/1.1 200 OK

Risk   : 🟢 LOW

Reason : HTTP is normal but unencrypted
Scan Complete — 2 open port(s) found

Duration      — 203.24 seconds



## ⚠️ Disclaimer
This tool is for educational purposes only.
Only scan targets you have permission to scan.

## 👨‍💻 Author
Rishvith K.N — Cybersecurity Undergraduate, J.N.N Institute of Engineering