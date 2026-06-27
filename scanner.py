import socket
import datetime
import argparse
import sys
import time

# --- Service Names ---
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}

# --- Risk Levels ---
RISK_LEVELS = {
    21:   ("HIGH",   "FTP sends credentials in plain text"),
    22:   ("MEDIUM", "SSH can be brute forced if weak password"),
    23:   ("HIGH",   "Telnet is unencrypted, avoid using it"),
    25:   ("MEDIUM", "SMTP can be abused for spam"),
    53:   ("MEDIUM", "DNS can be used for amplification attacks"),
    80:   ("LOW",    "HTTP is normal but unencrypted"),
    110:  ("MEDIUM", "POP3 may transmit emails in plain text"),
    143:  ("MEDIUM", "IMAP may transmit emails in plain text"),
    443:  ("LOW",    "HTTPS is encrypted and safe"),
    3306: ("HIGH",   "MySQL database should never be public"),
    3389: ("HIGH",   "RDP is a common ransomware target"),
    8080: ("LOW",    "Alternative HTTP port, usually safe")
}

def get_service(port):
    return COMMON_SERVICES.get(port, "Unknown")

def get_risk(port):
    return RISK_LEVELS.get(port, ("INFO", "Port not in risk database"))

def get_banner(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((target, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner.split("\n")[0]
    except:
        return "No banner"

def scan_port(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((target, port))
        sock.close()
        return result == 0
    except:
        return False

def risk_badge(level):
    badges = {
        "HIGH":   "🔴 HIGH",
        "MEDIUM": "🟡 MEDIUM",
        "LOW":    "🟢 LOW",
        "INFO":   "🔵 INFO"
    }
    return badges.get(level, "🔵 INFO")

def validate_target(target):
    try:
        ip = socket.gethostbyname(target)
        print(f"✅ Target resolved: {target} → {ip}")
        return True
    except socket.gaierror:
        print(f"❌ Error: Cannot resolve '{target}'")
        print("   Check the hostname or your internet connection.")
        return False

def validate_ports(start, end):
    if not (1 <= start <= 65535):
        print(f"❌ Error: Start port {start} is invalid. Must be 1–65535.")
        return False
    if not (1 <= end <= 65535):
        print(f"❌ Error: End port {end} is invalid. Must be 1–65535.")
        return False
    if start > end:
        print(f"❌ Error: Start port ({start}) cannot be greater than end port ({end}).")
        return False
    return True

# --- Progress Bar ---
def progress_bar(current, total):
    # Calculate how far we are in percentage
    percent  = int((current / total) * 100)
    # Build the bar — filled blocks vs empty blocks
    filled   = int(percent / 2)  # 50 chars wide total
    bar      = "█" * filled + "░" * (50 - filled)
    # \r means go back to start of line and overwrite
    print(f"\r  [{bar}] {percent}% | Port {current}", end="", flush=True)

# --- HTML Report ---
def generate_report(target, open_ports, scan_time, duration):
    high   = [p for p in open_ports if p["risk"] == "HIGH"]
    medium = [p for p in open_ports if p["risk"] == "MEDIUM"]
    low    = [p for p in open_ports if p["risk"] == "LOW"]

    rows = ""
    for p in open_ports:
        risk = p["risk"]
        if risk == "HIGH":
            color = "#ff4d4d"
        elif risk == "MEDIUM":
            color = "#ffaa00"
        elif risk == "LOW":
            color = "#00cc66"
        else:
            color = "#4da6ff"

        rows += f"""
        <tr>
            <td>{p['port']}</td>
            <td>{p['service']}</td>
            <td>{p['banner']}</td>
            <td><span style="background:{color};
                color:white; padding:4px 10px;
                border-radius:12px; font-weight:bold;">
                {risk}</span></td>
            <td>{p['reason']}</td>
        </tr>
        """

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Port Scanner Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #0d0d0d;
                color: #f0f0f0;
                padding: 30px;
            }}
            h1 {{ color: #00ccff; }}
            h3 {{ color: #aaaaaa; }}
            .summary {{
                display: flex;
                gap: 20px;
                margin: 20px 0;
            }}
            .card {{
                padding: 15px 25px;
                border-radius: 10px;
                font-size: 18px;
                font-weight: bold;
            }}
            .high   {{ background: #ff4d4d; }}
            .medium {{ background: #ffaa00; color: #000; }}
            .low    {{ background: #00cc66; }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 20px;
            }}
            th {{
                background: #1a1a2e;
                color: #00ccff;
                padding: 12px;
                text-align: left;
            }}
            td {{
                padding: 10px 12px;
                border-bottom: 1px solid #222;
            }}
            tr:hover {{ background: #1a1a1a; }}
            .footer {{
                margin-top: 30px;
                color: #555;
                font-size: 13px;
            }}
        </style>
    </head>
    <body>
        <h1>🔐 Network Port Scanner Report</h1>
        <h3>Target: {target} &nbsp;|&nbsp; Scanned: {scan_time} &nbsp;|&nbsp; Duration: {duration}s</h3>

        <div class="summary">
            <div class="card high">🔴 HIGH: {len(high)}</div>
            <div class="card medium">🟡 MEDIUM: {len(medium)}</div>
            <div class="card low">🟢 LOW: {len(low)}</div>
            <div class="card" style="background:#333;">
                📋 TOTAL: {len(open_ports)}
            </div>
        </div>

        <table>
            <tr>
                <th>PORT</th>
                <th>SERVICE</th>
                <th>BANNER</th>
                <th>RISK</th>
                <th>REASON</th>
            </tr>
            {rows}
        </table>

        <div class="footer">
            Generated by Network Port Scanner — Built with Python
        </div>
    </body>
    </html>
    """

    with open("report.html", "w", encoding="utf-8") as f:
        f.write(html)

    print("\n✅ Report saved as report.html")
    print("👉 Open it in your browser to view!")

# --- Main Scanner ---
def run_scanner(target, start_port, end_port):
    scan_time  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total      = end_port - start_port + 1

    print("\n" + "-" * 70)
    print(f"  Scanning Target : {target}")
    print(f"  Ports           : {start_port} to {end_port} ({total} ports)")
    print(f"  Started At      : {scan_time}")
    print("-" * 70 + "\n")

    open_ports = []
    start_time = time.time()  # Record when scan started

    for i, port in enumerate(range(start_port, end_port + 1), 1):
        progress_bar(i, total)
        if scan_port(target, port):
            service      = get_service(port)
            banner       = get_banner(target, port)
            risk, reason = get_risk(port)

            print(f"\n\n  [OPEN] Port {port} — {service}")
            print(f"         Banner : {banner}")
            print(f"         Risk   : {risk_badge(risk)}")
            print(f"         Reason : {reason}\n")

            open_ports.append({
                "port":    port,
                "service": service,
                "banner":  banner,
                "risk":    risk,
                "reason":  reason
            })

    # Calculate how long the scan took
    duration = round(time.time() - start_time, 2)

    print("\n" + "-" * 70)
    print(f"  Scan Complete — {len(open_ports)} open port(s) found")
    print(f"  Duration      — {duration} seconds")
    print("-" * 70)

    high   = [p for p in open_ports if p["risk"] == "HIGH"]
    medium = [p for p in open_ports if p["risk"] == "MEDIUM"]
    low    = [p for p in open_ports if p["risk"] == "LOW"]

    print(f"\n  🔴 HIGH   : {len(high)} port(s)")
    print(f"  🟡 MEDIUM : {len(medium)} port(s)")
    print(f"  🟢 LOW    : {len(low)} port(s)")
    print("-" * 70)

    generate_report(target, open_ports, scan_time, duration)
    return open_ports

# --- CLI ---
def main():
    parser = argparse.ArgumentParser(
        description="🔐 Network Port Scanner & Vulnerability Reporter",
        epilog="Example: python scanner.py --target scanme.nmap.org --start 1 --end 100"
    )
    parser.add_argument("--target", required=True,
                        help="Target IP address or hostname")
    parser.add_argument("--start",  type=int, default=1,
                        help="Start port (default: 1)")
    parser.add_argument("--end",    type=int, default=1024,
                        help="End port (default: 1024)")

    args = parser.parse_args()

    print("\n🔐 Network Port Scanner & Vulnerability Reporter")
    print("=" * 70)

    if not validate_target(args.target):
        sys.exit(1)
    if not validate_ports(args.start, args.end):
        sys.exit(1)

    run_scanner(args.target, args.start, args.end)

main()