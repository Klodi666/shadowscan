#!/usr/bin/env python3
# ShadowScan v3.2 — All-in-one script (no nmap)
# Features: Quick/Full/Custom/UDP scans, Shodan, WHOIS (optional), Subdomain enum, SSL/TLS, CVE lookup, HTML report + graphs.
# Author: adapted for you
# Use only on authorized targets.

import socket
import requests
import json
import os
import ssl
import datetime
import concurrent.futures
import base64
from io import BytesIO
from urllib.parse import quote_plus

# Optional libs
try:
    import whois as whois_mod
    WHOIS_AVAILABLE = True
except Exception:
    WHOIS_AVAILABLE = False

try:
    import matplotlib.pyplot as plt
    PLOTTING_AVAILABLE = True
except Exception:
    PLOTTING_AVAILABLE = False

# ---------- CONFIG ----------
SHODAN_API_KEY = "hsTUfMbKFXWjzLyG9rA6dhIoq8G5QURU"  # you provided this
NVD_SEARCH_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="
GEOIP_URL = "http://ip-api.com/json/"
RESULTS_DIR = "results"
THREADS = 200
SOCKET_TIMEOUT = 0.5
# ----------------------------

# Global state for menu
STATE = {
    "target_raw": None,
    "target_ip": None,
    "target_domain": None,
    "ports": [],         # list of (port, banner)
    "udp_ports": [],     # list of (port, response)
    "shodan": None,
    "whois": None,
    "subdomains": [],
    "ssl": None,
    "cves": {},          # service -> list of (cve, desc, score, severity)
}

TOP_100 = [
    80, 443, 22, 21, 23, 25, 110, 143, 53, 135, 139, 445, 3389, 3306, 8080, 8443, 5900, 993, 995,
    1723, 111, 199, 389, 465, 587, 554, 20, 179, 512, 513, 514, 520, 1025, 2049, 5060, 5901, 6000,
    6667, 123, 161, 162, 10000, 5061, 873, 69, 119, 3899, 49152, 49153, 49154, 49155, 49156, 49157,
    8444, 8888, 9000, 9999, 32768, 49158, 49159, 49160, 49161, 49163, 49165, 49167, 49175, 49176,
    49177, 49178, 49179, 49180, 49181, 49182, 49183, 49184, 49185, 49186, 49187, 49188, 49189, 49190,
    49191, 49192, 49193, 49194, 49195, 49196, 49197, 49198, 49199, 49200, 49201, 49202, 49203, 49204
]

# ------------------------
# Utilities
# ------------------------
def ensure_results_dir():
    if not os.path.exists(RESULTS_DIR):
        os.makedirs(RESULTS_DIR)

def resolve_target(raw: str):
    """Return (ip, domain_or_none). domain_or_none is None if raw is an IP."""
    raw = raw.strip()
    ip = None
    domain = None
    # check if raw already IP
    try:
        socket.inet_aton(raw)
        ip = raw
    except Exception:
        # treat as domain
        domain = raw
        try:
            ip = socket.gethostbyname(domain)
        except Exception:
            ip = None
    return ip, domain

def parse_ports_arg(s: str):
    """Parse a port spec like '22,80,1000-2000' -> sorted list"""
    s = s.strip()
    if not s:
        return []
    parts = [p.strip() for p in s.split(',') if p.strip()]
    ports = set()
    for p in parts:
        if '-' in p:
            a,b = p.split('-',1)
            try:
                a_i = int(a); b_i = int(b)
                if a_i > b_i:
                    a_i, b_i = b_i, a_i
                ports.update(range(max(1,a_i), min(65535,b_i)+1))
            except:
                continue
        else:
            try:
                ports.add(int(p))
            except:
                continue
    return sorted([x for x in ports if 1 <= x <= 65535])

# ------------------------
# Scanning
# ------------------------
def tcp_scan_port(ip, port, timeout=SOCKET_TIMEOUT):
    """Try to connect; return (port, is_open, banner)"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        err = s.connect_ex((ip, port))
        if err == 0:
            banner = ""
            try:
                s.settimeout(0.5)
                banner = s.recv(1024).decode(errors='ignore').strip()
            except:
                banner = ""
            s.close()
            return (port, True, banner)
        s.close()
        return (port, False, "")
    except Exception:
        return (port, False, "")

def udp_probe_port(ip, port, timeout=SOCKET_TIMEOUT):
    """Send empty UDP packet and wait for response — best-effort"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(b"\x00", (ip, port))
        try:
            data, _ = s.recvfrom(1024)
            s.close()
            return (port, True, data.decode(errors='ignore').strip())
        except socket.timeout:
            s.close()
            return (port, False, "")
        except:
            s.close()
            return (port, False, "")
    except:
        return (port, False, "")

def scan_ports_concurrent(ip, ports, threads=THREADS, timeout=SOCKET_TIMEOUT, udp=False):
    open_list = []
    if not ports:
        return open_list
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, len(ports))) as ex:
        futures = {}
        if udp:
            for p in ports:
                futures[ex.submit(udp_probe_port, ip, p, timeout)] = p
        else:
            for p in ports:
                futures[ex.submit(tcp_scan_port, ip, p, timeout)] = p
        for fut in concurrent.futures.as_completed(futures):
            try:
                port, is_open, banner = fut.result()
                if is_open:
                    open_list.append((port, banner or ""))
            except Exception:
                pass
    return sorted(open_list, key=lambda x: x[0])

# ------------------------
# Shodan
# ------------------------
def check_shodan(ip):
    url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}"
    try:
        r = requests.get(url, timeout=10)
        data = r.json()
        # handle common errors gracefully
        if isinstance(data, dict) and data.get("error"):
            # e.g., "Requires membership or higher to access"
            return {"indexed": False, "error": data.get("error")}
        # success
        return {"indexed": True, "data": data}
    except Exception as e:
        return {"indexed": False, "error": str(e)}

# ------------------------
# WHOIS / RDAP fallback
# ------------------------
def whois_lookup(name):
    if WHOIS_AVAILABLE:
        try:
            w = whois_mod.whois(name)
            return {"error": None, "whois": w}
        except Exception as e:
            return {"error": f"whois module failed: {e}"}
    # fallback RDAP for domains or ip-api for IP geo
    try:
        # domain?
        if name and not is_ip(name):
            url = f"https://rdap.org/domain/{name}"
            r = requests.get(url, timeout=8)
            return {"error": None, "whois": r.json()}
        else:
            # IP -> use ip-api for basic ownership info
            r = requests.get(GEOIP_URL + name, timeout=8)
            return {"error": None, "whois": r.json()}
    except Exception as e:
        return {"error": str(e)}

def is_ip(s):
    try:
        socket.inet_aton(s)
        return True
    except:
        return False

# ------------------------
# Subdomain enumeration (basic)
# ------------------------
COMMON_SUBS = ["www","mail","ftp","webmail","smtp","dev","test","ns1","ns2","vpn","api","admin","portal","git","beta"]
def subdomain_enum(domain):
    found = []
    if not domain:
        return found
    for sub in COMMON_SUBS:
        fqdn = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(fqdn)
            found.append((fqdn, ip))
        except:
            pass
    return found

# ------------------------
# SSL/TLS scan
# ------------------------
def ssl_scan(domain):
    if not domain:
        return {"error": "No domain provided for SSL scan"}
    if is_ip(domain):
        return {"error": "SSL scan skipped for plain IP (provide a domain)"}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                # convert notAfter to readable
                return {"error": None, "cert": cert}
    except Exception as e:
        return {"error": str(e)}

# ------------------------
# CVE lookup (NVD simple keyword search)
# ------------------------
def get_cves_for_service(service_name, max_results=5):
    out = []
    if not service_name:
        return out
    try:
        q = quote_plus(service_name)
        url = f"{NVD_SEARCH_URL}{q}&resultsPerPage={max_results}"
        r = requests.get(url, timeout=12)
        data = r.json()
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "N/A")
            desc = ""
            # descriptions can be multiple; pick first English-like
            for d in cve.get("descriptions", []):
                if d.get("lang") in (None, "en"):
                    desc = d.get("value", "")
                    break
            # try a few metric paths
            score = "N/A"
            sev = "N/A"
            metrics = cve.get("metrics", {}) or {}
            if "cvssMetricV31" in metrics:
                try:
                    base = metrics["cvssMetricV31"][0]["cvssData"]
                    score = base.get("baseScore", "N/A")
                    sev = base.get("baseSeverity", "N/A")
                except:
                    pass
            elif "impact" in item:
                try:
                    score = item["impact"].get("baseMetricV3", {}).get("cvssV3", {}).get("baseScore", "N/A")
                except:
                    pass
            out.append((cve_id, desc, score, sev))
    except Exception:
        pass
    return out

# ------------------------
# Graphs (matplotlib -> base64 PNG)
# ------------------------
def fig_to_base64_png(fig):
    buf = BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight")
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode("ascii")

def create_graphs(state):
    graphs = {}
    if not PLOTTING_AVAILABLE:
        return graphs
    # Open ports bar (port numbers)
    if state["ports"]:
        ports = [p for p,_ in state["ports"]]
        fig, ax = plt.subplots(figsize=(8,3))
        ax.bar(range(len(ports)), ports)
        ax.set_title("Open Ports (port numbers)")
        ax.set_xlabel("Index")
        ax.set_ylabel("Port")
        graphs["ports"] = fig_to_base64_png(fig)
    # CVE severity pie
    counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0,"N/A":0}
    for svc, vulns in state["cves"].items():
        for _cve, _desc, _score, sev in vulns:
            if not sev: sev = "N/A"
            sev_up = sev.upper()
            if sev_up in counts:
                counts[sev_up] += 1
            else:
                counts["N/A"] += 1
    total = sum(counts.values())
    if total>0:
        labels = []
        vals = []
        for k,v in counts.items():
            if v>0:
                labels.append(f"{k} ({v})")
                vals.append(v)
        fig, ax = plt.subplots(figsize=(5,5))
        ax.pie(vals, labels=labels, autopct="%1.1f%%")
        ax.set_title("CVE Severity Distribution")
        graphs["cves"] = fig_to_base64_png(fig)
    return graphs

# ------------------------
# Report generation (HTML)
# ------------------------
def generate_html_report(state):
    ensure_results_dir()
    t = state["target_ip"] or state["target_domain"] or state["target_raw"] or "unknown"
    filename = os.path.join(RESULTS_DIR, f"shadowscan_report_{t}_{datetime.datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.html")
    graphs = create_graphs(state)
    with open(filename, "w", encoding="utf-8") as f:
        f.write("<!doctype html><html><head><meta charset='utf-8'><title>ShadowScan Report</title>")
        f.write("<style>body{font-family:Arial,Helvetica,sans-serif;padding:18px;} h1{color:#222} table{border-collapse:collapse;width:100%;} th,td{border:1px solid #ccc;padding:8px;text-align:left;} th{background:#333;color:#fff} .CRITICAL{background:#ffcccc;} .HIGH{background:#ffe6cc;} .MEDIUM{background:#ffffcc;} .LOW{background:#e6ffe6;} pre{white-space:pre-wrap;}</style>")
        f.write("</head><body>")
        f.write(f"<h1>ShadowScan Report</h1><p>Generated: {datetime.datetime.utcnow().isoformat()} UTC</p>")

        # Target summary
        f.write("<h2>Target Summary</h2><table>")
        f.write(f"<tr><td><b>Raw input</b></td><td>{escape_html(state['target_raw'] or '')}</td></tr>")
        f.write(f"<tr><td><b>IP</b></td><td>{escape_html(state['target_ip'] or '')}</td></tr>")
        f.write(f"<tr><td><b>Domain</b></td><td>{escape_html(state['target_domain'] or '')}</td></tr>")
        # geoip quick if ip
        if state['target_ip']:
            try:
                geo = requests.get(GEOIP_URL + state['target_ip'], timeout=6).json()
                f.write(f"<tr><td><b>Country</b></td><td>{escape_html(str(geo.get('country','')))} ({escape_html(str(geo.get('countryCode','')) )})</td></tr>")
                f.write(f"<tr><td><b>ISP</b></td><td>{escape_html(str(geo.get('isp','')))}</td></tr>")
                f.write(f"<tr><td><b>ASN</b></td><td>{escape_html(str(geo.get('as','')))}</td></tr>")
            except:
                pass
        f.write("</table>")

        # Open ports
        f.write("<h2>Open Ports & Services</h2>")
        if state["ports"]:
            f.write("<table><tr><th>Port</th><th>Banner / Service</th></tr>")
            for p,b in state["ports"]:
                f.write(f"<tr><td>{p}</td><td>{escape_html(b or '')}</td></tr>")
            f.write("</table>")
            if "ports" in graphs:
                f.write(f"<h3>Open ports chart</h3><img src='data:image/png;base64,{graphs['ports']}' alt='ports chart'/>")
        else:
            f.write("<p><em>No open TCP ports recorded (run a scan first).</em></p>")

        # UDP
        f.write("<h2>UDP Probe Results</h2>")
        if state["udp_ports"]:
            f.write("<table><tr><th>Port</th><th>Response</th></tr>")
            for p,r in state["udp_ports"]:
                f.write(f"<tr><td>{p}</td><td>{escape_html(r or '')}</td></tr>")
            f.write("</table>")
        else:
            f.write("<p><em>No UDP responses recorded.</em></p>")

        # Exploits simulation (derive from banners)
        f.write("<h2>Exploitation Simulation (Safe)</h2>")
        if state["ports"]:
            f.write("<ul>")
            for p,b in state["ports"]:
                sim = simulate_exploit_from_banner(b, p)
                f.write(f"<li>Port {p}: {escape_html(sim)}</li>")
            f.write("</ul>")
        else:
            f.write("<p><em>No scan to simulate exploits from.</em></p>")

        # CVEs
        f.write("<h2>Detected CVEs (NVD)</h2>")
        if state["cves"]:
            f.write("<table><tr><th>Service</th><th>CVE</th><th>Description</th><th>Score</th><th>Severity</th></tr>")
            for svc, vulns in state["cves"].items():
                if not vulns:
                    f.write(f"<tr><td>{escape_html(svc)}</td><td colspan='4'>No CVEs found</td></tr>")
                else:
                    for cve_id, desc, score, sev in vulns:
                        sev_class = escape_html(sev or "N/A").upper()
                        f.write(f"<tr class='{sev_class}'><td>{escape_html(svc)}</td><td><a href='https://nvd.nist.gov/vuln/detail/{escape_html(cve_id)}' target='_blank'>{escape_html(cve_id)}</a></td><td>{escape_html((desc or '')[:300])}</td><td>{escape_html(str(score))}</td><td>{escape_html(str(sev))}</td></tr>")
            f.write("</table>")
            if "cves" in graphs:
                f.write(f"<h3>CVE severity distribution</h3><img src='data:image/png;base64,{graphs['cves']}' alt='cve chart'/>")
        else:
            f.write("<p><em>No CVE lookups performed.</em></p>")

        # Shodan
        f.write("<h2>Shodan</h2>")
        if state["shodan"]:
            if state["shodan"].get("error"):
                f.write(f"<p><em>Shodan: {escape_html(state['shodan']['error'])}</em></p>")
            elif state["shodan"].get("indexed"):
                f.write("<p><strong>Indexed in Shodan</strong></p>")
                f.write("<pre>" + escape_html(json.dumps(state["shodan"].get("data", {}), indent=2)) + "</pre>")
            else:
                f.write("<p><em>Not indexed in Shodan.</em></p>")
        else:
            f.write("<p><em>Shodan check not performed.</em></p>")

        # WHOIS
        f.write("<h2>WHOIS / RDAP</h2>")
        if state["whois"]:
            if state["whois"].get("error"):
                f.write(f"<p><em>WHOIS: {escape_html(state['whois']['error'])}</em></p>")
            else:
                f.write("<pre>" + escape_html(json.dumps(state["whois"].get("whois") if isinstance(state["whois"].get("whois"), (dict,list)) else str(state["whois"].get("whois")), default=str, indent=2)) + "</pre>")
        else:
            f.write("<p><em>WHOIS not performed.</em></p>")

        # Subdomains
        f.write("<h2>Subdomain Enumeration</h2>")
        if state["subdomains"]:
            f.write("<ul>")
            for s,ip in state["subdomains"]:
                f.write(f"<li>{escape_html(s)} → {escape_html(ip)}</li>")
            f.write("</ul>")
        else:
            f.write("<p><em>No subdomains found (or not enumerated).</em></p>")

        # SSL/TLS
        f.write("<h2>SSL/TLS Certificate</h2>")
        if state["ssl"]:
            if state["ssl"].get("error"):
                f.write(f"<p><em>SSL: {escape_html(state['ssl']['error'])}</em></p>")
            else:
                f.write("<pre>" + escape_html(json.dumps(state["ssl"].get("cert"), indent=2, default=str)) + "</pre>")
        else:
            f.write("<p><em>SSL scan not performed.</em></p>")

        f.write(f"<hr><p>Report generated by ShadowScan {escape_html('v3.2')}</p>")
        f.write("</body></html>")
    print(f"[+] Report saved: {os.path.abspath(filename)}")

# ------------------------
# Helpers for report content
# ------------------------
def escape_html(s):
    if s is None:
        return ""
    return str(s).replace("PLACEHOLDER","PLACEHOLDER").replace("<","<").replace(">",">").replace('""','""').replace('"','"')

def simulate_exploit_from_banner(banner, port):
    b = (banner or "").lower()
    if "apache" in b or port in (80,8080,443,8443):
        return "Simulated web-server checks (directory indexing, default pages) — safe mode"
    if "ftp" in b or port==21:
        return "Simulated FTP anonymous login check"
    if "ssh" in b or port==22:
        return "Simulated SSH weak-key/password check (no attack performed)"
    if "smtp" in b or port in (25,587):
        return "Simulated email server config checks (open relay test - simulated)"
    return "No specific simulation available"

# ------------------------
# Menu handlers
# ------------------------
def opt_quick_scan():
    ip = STATE["target_ip"]
    if not ip:
        print("No IP resolved for target. Set a valid target first.")
        return
    print("[*] Running quick scan (top 100 ports)...")
    STATE["ports"] = scan_ports_concurrent(ip, TOP_100, threads=200)
    print(f"[+] Quick scan done. {len(STATE['ports'])} open ports found.")

def opt_full_scan():
    ip = STATE["target_ip"]
    if not ip:
        print("No IP resolved for target. Set a valid target first.")
        return
    print("[!] Full scan will probe ports 1..65535 and may take a long time.")
    confirm = input("Type YES to continue: ").strip()
    if confirm != "YES":
        print("Cancelled.")
        return
    all_ports = list(range(1, 65536))
    STATE["ports"] = scan_ports_concurrent(ip, all_ports, threads=300, timeout=0.3)
    print(f"[+] Full scan done. {len(STATE['ports'])} open ports found.")

def opt_custom_scan():
    ip = STATE["target_ip"]
    if not ip:
        print("No IP resolved for target. Set a valid target first.")
        return
    s = input("Enter ports (e.g. 22,80,1000-2000): ")
    ports = parse_ports_arg(s)
    if not ports:
        print("No valid ports parsed.")
        return
    STATE["ports"] = scan_ports_concurrent(ip, ports, threads=min(500,len(ports)))
    print(f"[+] Custom scan done. {len(STATE['ports'])} open ports found.")

def opt_udp_scan():
    ip = STATE["target_ip"]
    if not ip:
        print("No IP resolved for target.")
        return
    print("[*] UDP probes (best-effort) — probing top 100 ports")
    STATE["udp_ports"] = []
    # use simple small set
    udp_ports = TOP_100[:50]
    res = scan_ports_concurrent(ip, udp_ports, threads=100, udp=True)
    # res is list of (port, is_open, banner) for UDP probe - adjust to (port,response)
    udp_results = []
    for port_tuple in res:
        # our udp_probe_port returns (port, True/False, banner)
        # but scan_ports_concurrent for udp returns (port,banner) only when True
        if isinstance(port_tuple, tuple):
            if len(port_tuple)==3:
                port, ok, resp = port_tuple
                if ok:
                    udp_results.append((port, resp))
            elif len(port_tuple)==2:
                port, resp = port_tuple
                udp_results.append((port, resp))
    STATE["udp_ports"] = udp_results
    print(f"[+] UDP probing complete. {len(udp_results)} responses.")

def opt_shodan_lookup():
    ip = STATE["target_ip"] or STATE["target_raw"]
    if not ip:
        print("No target to check.")
        return
    print("[*] Querying Shodan...")
    r = check_shodan(ip)
    STATE["shodan"] = r
    if r.get("indexed"):
        print("[+] Shodan: IP indexed.")
    else:
        print("[!] Shodan: not indexed or error:", r.get("error"))

def opt_whois():
    name = STATE["target_domain"] or STATE["target_ip"] or STATE["target_raw"]
    if not name:
        print("No target to WHOIS.")
        return
    print("[*] Performing WHOIS/RDAP lookup...")
    r = whois_lookup(name)
    STATE["whois"] = r
    if r.get("error"):
        print("[!] WHOIS error:", r.get("error"))
    else:
        print("[+] WHOIS/RDAP lookup saved.")

def opt_subdomains():
    domain = STATE["target_domain"]
    if not domain:
        print("Subdomain enumeration requires a domain (not an IP).")
        return
    print("[*] Enumerating common subdomains...")
    found = subdomain_enum(domain)
    STATE["subdomains"] = found
    print(f"[+] Subdomain enum complete. {len(found)} found.")

def opt_ssl_scan():
    domain = STATE["target_domain"] or STATE["target_ip"]
    if not domain:
        print("No domain/IP provided.")
        return
    print("[*] Performing SSL/TLS scan (domain only).")
    r = ssl_scan(domain)
    STATE["ssl"] = r
    if r.get("error"):
        print("[!] SSL scan error:", r.get("error"))
    else:
        print("[+] SSL certificate obtained.")

def opt_generate_report():
    # Do CVE lookups for detected services (best-effort)
    if STATE["ports"]:
        for p,b in STATE["ports"]:
            svc = (b.split()[0] if b else f"port{p}").strip().lower()
            if svc not in STATE["cves"]:
                STATE["cves"][svc] = get_cves_for_service(svc)
    generate_html_report(STATE)

# ------------------------
# Entrypoint menu
# ------------------------
def menu():
    print_banner()
    raw = input("Enter target (IP or domain): ").strip()
    if not raw:
        print("No target provided. Exiting.")
        return
    STATE["target_raw"] = raw
    ip, domain = resolve_target(raw)
    STATE["target_ip"] = ip
    STATE["target_domain"] = domain
    print(f"Resolved target -> IP: {ip}  Domain: {domain}")

    while True:
        print("""
[1] Quick Scan (Top 100 ports)
[2] Full Scan (All 65535 ports)
[3] Custom Port Scan
[4] UDP Scan
[5] Shodan Lookup
[6] WHOIS Lookup
[7] Subdomain Enumeration
[8] SSL/TLS Scan
[9] Generate Full Report (HTML)
[0] Exit
""")
        choice = input("Select option: ").strip()
        if choice == "1":
            opt_quick_scan()
        elif choice == "2":
            opt_full_scan()
        elif choice == "3":
            opt_custom_scan()
        elif choice == "4":
            opt_udp_scan()
        elif choice == "5":
            opt_shodan_lookup()
        elif choice == "6":
            opt_whois()
        elif choice == "7":
            opt_subdomains()
        elif choice == "8":
            opt_ssl_scan()
        elif choice == "9":
            opt_generate_report()
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid option. Try again.")

def print_banner():
    print(r"""
  ____  _               _    ____
 / ___|| |__   ___  ___| | _/ ___|  ___ __ _ _ __
 \___ \| '_ \ / _ \/ __| |/ /\___ \ / __/ _` | '_ \
  ___) | | | |  __/ (__|   <  ___) | (_| (_| | | | |
 |____/|_| |_|\___|\___|_|\_\|____/ \___\__,_|_| |_|

        ShadowScan v3.2 — ethical & authorized use only
    """)

# Run
if __name__ == "__main__":
    menu()