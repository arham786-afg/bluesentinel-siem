#!/usr/bin/env python3
"""
BlueSentinel Log Generator
Generates realistic security event logs for testing
"""

import random
import json
from datetime import datetime, timedelta
import os
from colorama import Fore, Style, init

init(autoreset=True)

class SecurityLogGenerator:
    def __init__(self, output_dir="logs"):
        self.output_dir = output_dir
        self.ensure_directories()
        
        # Realistic data for log generation
        self.usernames = ["admin", "john.doe", "jane.smith", "bob.wilson", 
                         "alice.jones", "service_account", "backup_user"]
        self.attacker_ips = ["192.168.1.100", "10.0.0.50", "172.16.0.200",
                            "45.33.32.156", "185.220.101.67"]
        self.legitimate_ips = ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
        self.processes = ["powershell.exe", "cmd.exe", "explorer.exe", 
                         "chrome.exe", "notepad.exe", "python.exe"]
        self.suspicious_processes = ["mimikatz.exe", "nc.exe", "psexec.exe",
                                    "procdump.exe", "certutil.exe"]
        self.urls = ["/admin", "/login", "/api/users", "/dashboard", 
                    "/config", "/upload"]
        
    def ensure_directories(self):
        """Create log directories if they don't exist"""
        dirs = [
            self.output_dir,
            f"{self.output_dir}/windows",
            f"{self.output_dir}/linux",
            f"{self.output_dir}/web"
        ]
        for directory in dirs:
            os.makedirs(directory, exist_ok=True)
    
    def generate_timestamp(self, minutes_ago=0):
        """Generate timestamp"""
        dt = datetime.now() - timedelta(minutes=minutes_ago)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    
    def generate_windows_login_events(self, count=100, include_attacks=True):
        """Generate Windows login events (Event ID 4624, 4625)"""
        events = []
        
        print(f"{Fore.CYAN}[*] Generating {count} Windows login events...{Style.RESET_ALL}")
        
        for i in range(count):
            # 80% legitimate, 20% failed logins
            if random.random() < 0.8:
                event_id = 4624  # Successful login
                username = random.choice(self.usernames[:5])  # Legitimate users
                source_ip = random.choice(self.legitimate_ips)
                logon_type = random.choice([2, 3, 10])  # Interactive, Network, Remote
            else:
                event_id = 4625  # Failed login
                if include_attacks and random.random() < 0.5:
                    # Simulate brute force
                    username = random.choice(["admin", "administrator", "root"])
                    source_ip = random.choice(self.attacker_ips)
                else:
                    username = random.choice(self.usernames)
                    source_ip = random.choice(self.legitimate_ips)
                logon_type = random.choice([2, 3])
            
            event = {
                "timestamp": self.generate_timestamp(random.randint(0, 1440)),
                "event_id": event_id,
                "event_type": "Windows Security",
                "computer": "WORKSTATION-01",
                "username": username,
                "domain": "CORP",
                "source_ip": source_ip,
                "logon_type": logon_type,
                "status": "Success" if event_id == 4624 else "Failed",
                "process": "winlogon.exe"
            }
            events.append(event)
        
        # Save to file
        output_file = f"{self.output_dir}/windows/login_events.json"
        with open(output_file, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"{Fore.GREEN}[+] Saved to {output_file}{Style.RESET_ALL}")
        return events
    
    def generate_process_creation_events(self, count=50, include_suspicious=True):
        """Generate process creation events (Event ID 4688)"""
        events = []
        
        print(f"{Fore.CYAN}[*] Generating {count} process creation events...{Style.RESET_ALL}")
        
        for i in range(count):
            # 90% legitimate, 10% suspicious
            if include_suspicious and random.random() < 0.1:
                process = random.choice(self.suspicious_processes)
                parent_process = random.choice(["cmd.exe", "powershell.exe", "wscript.exe"])
                username = random.choice(["admin", "SYSTEM"])
            else:
                process = random.choice(self.processes)
                parent_process = "explorer.exe"
                username = random.choice(self.usernames[:5])
            
            event = {
                "timestamp": self.generate_timestamp(random.randint(0, 1440)),
                "event_id": 4688,
                "event_type": "Windows Security",
                "computer": "WORKSTATION-01",
                "username": username,
                "process_name": process,
                "parent_process": parent_process,
                "command_line": f"C:\\Windows\\System32\\{process}",
                "process_id": random.randint(1000, 9999)
            }
            events.append(event)
        
        output_file = f"{self.output_dir}/windows/process_events.json"
        with open(output_file, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"{Fore.GREEN}[+] Saved to {output_file}{Style.RESET_ALL}")
        return events
    
    def generate_web_logs(self, count=200, include_attacks=True):
        """Generate web server access logs"""
        events = []
        
        print(f"{Fore.CYAN}[*] Generating {count} web access logs...{Style.RESET_ALL}")
        
        for i in range(count):
            # 85% legitimate, 15% suspicious
            if include_attacks and random.random() < 0.15:
                # Generate attack patterns
                attack_type = random.choice(['sqli', 'xss', 'path_traversal', 'scan'])
                
                if attack_type == 'sqli':
                    url = f"{random.choice(self.urls)}?id=1' OR '1'='1"
                    status_code = random.choice([200, 500, 403])
                elif attack_type == 'xss':
                    url = f"{random.choice(self.urls)}?search=<script>alert(1)</script>"
                    status_code = 200
                elif attack_type == 'path_traversal':
                    url = f"{random.choice(self.urls)}?file=../../etc/passwd"
                    status_code = random.choice([404, 403])
                else:  # scan
                    url = random.choice(["/admin.php", "/.git/config", "/backup.zip", 
                                       "/phpMyAdmin", "/.env"])
                    status_code = 404
                
                source_ip = random.choice(self.attacker_ips)
                user_agent = "Mozilla/5.0 (Scanner/1.0)"
            else:
                url = random.choice(self.urls)
                status_code = random.choice([200, 200, 200, 304, 404])
                source_ip = random.choice(self.legitimate_ips)
                user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"
            
            event = {
                "timestamp": self.generate_timestamp(random.randint(0, 1440)),
                "event_type": "Web Access",
                "source_ip": source_ip,
                "method": random.choice(["GET", "POST", "GET", "GET"]),
                "url": url,
                "status_code": status_code,
                "user_agent": user_agent,
                "bytes_sent": random.randint(100, 50000),
                "response_time": random.uniform(0.01, 2.0)
            }
            events.append(event)
        
        output_file = f"{self.output_dir}/web/access_logs.json"
        with open(output_file, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"{Fore.GREEN}[+] Saved to {output_file}{Style.RESET_ALL}")
        return events
    
    def generate_linux_auth_logs(self, count=80, include_attacks=True):
        """Generate Linux authentication logs"""
        events = []
        
        print(f"{Fore.CYAN}[*] Generating {count} Linux auth logs...{Style.RESET_ALL}")
        
        for i in range(count):
            # 75% successful, 25% failed
            if random.random() < 0.75:
                status = "Accepted"
                username = random.choice(["ubuntu", "admin", "john"])
                source_ip = random.choice(self.legitimate_ips)
            else:
                status = "Failed"
                if include_attacks and random.random() < 0.6:
                    # Brute force attempt
                    username = random.choice(["root", "admin", "test", "user"])
                    source_ip = random.choice(self.attacker_ips)
                else:
                    username = random.choice(["ubuntu", "john"])
                    source_ip = random.choice(self.legitimate_ips)
            
            event = {
                "timestamp": self.generate_timestamp(random.randint(0, 1440)),
                "event_type": "Linux Auth",
                "hostname": "ubuntu-server-01",
                "service": "sshd",
                "status": status,
                "username": username,
                "source_ip": source_ip,
                "port": 22,
                "method": "publickey" if status == "Accepted" else "password"
            }
            events.append(event)
        
        output_file = f"{self.output_dir}/linux/auth_logs.json"
        with open(output_file, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"{Fore.GREEN}[+] Saved to {output_file}{Style.RESET_ALL}")
        return events
    
    def generate_network_traffic(self, count=150):
        """Generate network traffic logs"""
        events = []
        
        print(f"{Fore.CYAN}[*] Generating {count} network traffic events...{Style.RESET_ALL}")
        
        common_ports = [80, 443, 22, 3389, 445, 135, 139]
        suspicious_ports = [4444, 5555, 6666, 8888, 31337]
        
        for i in range(count):
            # 90% normal traffic, 10% suspicious
            if random.random() < 0.1:
                dst_port = random.choice(suspicious_ports)
                src_ip = random.choice(self.attacker_ips)
                dst_ip = random.choice(self.legitimate_ips)
                protocol = "TCP"
                bytes_sent = random.randint(1000, 100000)
            else:
                dst_port = random.choice(common_ports)
                src_ip = random.choice(self.legitimate_ips)
                dst_ip = random.choice(["8.8.8.8", "1.1.1.1", "172.217.164.174"])
                protocol = random.choice(["TCP", "UDP", "TCP"])
                bytes_sent = random.randint(100, 10000)
            
            event = {
                "timestamp": self.generate_timestamp(random.randint(0, 1440)),
                "event_type": "Network Traffic",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": random.randint(49152, 65535),
                "dst_port": dst_port,
                "protocol": protocol,
                "bytes_sent": bytes_sent,
                "packets": random.randint(1, 100),
                "action": "ALLOW"
            }
            events.append(event)
        
        output_file = f"{self.output_dir}/network_traffic.json"
        with open(output_file, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"{Fore.GREEN}[+] Saved to {output_file}{Style.RESET_ALL}")
        return events
    
    def generate_all_logs(self):
        """Generate complete dataset"""
        print(f"\n{Fore.YELLOW}{'='*60}")
        print("BlueSentinel Log Generator")
        print(f"{'='*60}{Style.RESET_ALL}\n")
        
        self.generate_windows_login_events(100, include_attacks=True)
        self.generate_process_creation_events(50, include_suspicious=True)
        self.generate_web_logs(200, include_attacks=True)
        self.generate_linux_auth_logs(80, include_attacks=True)
        self.generate_network_traffic(150)
        
        print(f"\n{Fore.GREEN}{'='*60}")
        print("✅ All logs generated successfully!")
        print(f"{'='*60}{Style.RESET_ALL}\n")
        print(f"📁 Location: {os.path.abspath(self.output_dir)}")
        print(f"\n{Fore.CYAN}Next step: Run the log collector to ingest into Elasticsearch{Style.RESET_ALL}")


if __name__ == "__main__":
    generator = SecurityLogGenerator()
    generator.generate_all_logs()