import socket
import os
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm
import datetime

def is_host_alive(ip):
    print("\n[+] Checking if host is reachable...")
    response = os.system(f"ping -n 1 {ip} >nul 2>&1") 
    return response == 0
def scan_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        result = s.connect_ex((ip, port))
        if result == 0:
            return port
    except:
        pass
    return None
def banner_grab(ip, port):
    try:
        s = socket.socket()
        s.settimeout(0.5)
        s.connect((ip, port))
        banner = s.recv(1024)
        return banner.decode(errors="ignore").strip()
    except:
        return "No banner"
    finally:
        try:
            s.close()
        except:
            pass
def identify_service(port):
    common = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        443: "HTTPS",
    }
    return common.get(port, "Unknown")

def save_results(ip, results):
    filename = f"scan_results_{ip.replace('.', '_')}.txt"
    with open(filename, "w") as file:
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        file.write(f"Scan Results for {ip}\n")
        file.write(f"Time: {now}\n")
        file.write("=" * 40 + "\n\n")

        if len(results) == 0:
            file.write("No open ports found.\n")
            return filename

        for port, service, banner in results:
            file.write(f"Port: {port}\n")
            file.write(f"Service: {service}\n")
            file.write(f"Banner: {banner}\n")
            file.write("-" * 40 + "\n")

    return filename

def scan(ip):
    print(f"\n==============================")
    print(f"      Scanning: {ip}")
    print(f"==============================")

    if not is_host_alive(ip):
        print("[!] Host is unreachable. Exiting.\n")
        return

    print("[+] Host is alive! Starting port scan...\n")

    open_ports = []
    ports = range(1, 1025)

    with ThreadPoolExecutor(max_workers=100) as executor:
        results = list(tqdm(executor.map(lambda p: scan_port(ip, p), ports),
                            total=len(ports),
                            desc="Scanning Ports",
                            unit="port"))

    for port in results:
        if port:
            service = identify_service(port)
            banner = banner_grab(ip, port)
            print(f"[+] Port {port} Open | Service: {service} | Banner: {banner}")
            open_ports.append((port, service, banner))

    filename = save_results(ip, open_ports)
    print(f"\n[+] Results saved to: {filename}")

    if not open_ports:
        print("No open ports found.\n")

target = input("Enter target IP: ")
scan(target)
