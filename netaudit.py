#!/usr/bin/env python3
import sys, socket, ssl, urllib.request
from datetime import datetime, timezone

HEADERS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
PORTS = {21: "FTP", 22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 3306: "MySQL", 8080: "Proxy"}

def audit(host):
    print(f"=== NetAudit-CLI Report: {host} ===")
    try:
        ip = socket.gethostbyname(host)
        print(f"[+] DNS IP     : {ip}")
    except Exception as e:
        print(f"[-] DNS Error  : {e}"); return
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
            days = (datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
            print(f"[+] SSL Valid  : {days} days remaining")
    except Exception as e:
        print(f"[-] SSL Error  : {e}")
    try:
        req = urllib.request.Request(f"https://{host}", headers={"User-Agent": "NetAudit-CLI/1.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            print(f"[+] HTTP       : {r.status} {r.reason}")
            hmap = {k.lower(): v for k, v in r.headers.items()}
            for h in HEADERS:
                print(f"    - {h:<26}: {'PRESENT' if h.lower() in hmap else 'MISSING'}")
    except Exception as e:
        print(f"[-] HTTP Error : {e}")
    open_p = [f"{p}/{n}" for p, n in PORTS.items() if (lambda s: (s.settimeout(0.5), s.connect_ex((ip, p)) == 0, s.close())[1])(socket.socket())]
    print("[+] Open Ports :", ", ".join(open_p) if open_p else "None")

if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit("Usage: python3 netaudit.py <domain.com>")
    audit(sys.argv[1].replace("https://", "").replace("http://", "").split("/")[0])
