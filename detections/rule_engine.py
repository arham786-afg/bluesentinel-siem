#!/usr/bin/env python3
"""
BlueSentinel Rule Engine
Processes security events against detection rules
"""

import yaml
import json
from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
from collections import defaultdict
from colorama import Fore, Style, init
import os

init(autoreset=True)

class RuleEngine:
    def __init__(self, rules_file="config/detection_rules.yaml", es_host="localhost", es_port=9200):
        self.rules_file = rules_file
        self.rules = []
        self.alerts = []
        self.event_cache = defaultdict(list)  # For threshold-based detection
        
        # Connect to Elasticsearch
        try:
            self.es = Elasticsearch([f"http://{es_host}:{es_port}"])
            if not self.es.ping():
                print(f"{Fore.RED}[!] Cannot connect to Elasticsearch{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[+] Connected to Elasticsearch{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Elasticsearch error: {e}{Style.RESET_ALL}")
            self.es = None
        
        self.load_rules()
    
    def load_rules(self):
        """Load detection rules from YAML file"""
        try:
            with open(self.rules_file, 'r') as f:
                config = yaml.safe_load(f)
                self.rules = [rule for rule in config.get('rules', []) if rule.get('enabled', True)]
                print(f"{Fore.GREEN}[+] Loaded {len(self.rules)} detection rules{Style.RESET_ALL}")
        except FileNotFoundError:
            print(f"{Fore.RED}[!] Rules file not found: {self.rules_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error loading rules: {e}{Style.RESET_ALL}")
    
    def check_simple_conditions(self, event, conditions):
        """Check if event matches simple rule conditions"""
        # Check event_type
        if 'event_type' in conditions:
            if event.get('event_type') != conditions['event_type']:
                return False
        
        # Check event_id
        if 'event_id' in conditions:
            expected_id = str(conditions['event_id'])
            actual_id = str(event.get('event_id', ''))
            if actual_id != expected_id:
                return False
        
        # Check status
        if 'status' in conditions:
            if event.get('status') != conditions['status']:
                return False
        
        # Check username
        if 'username' in conditions:
            usernames = conditions['username']
            if isinstance(usernames, str):
                usernames = [usernames]
            if event.get('username') not in usernames:
                return False
        
        # Check process_name
        if 'process_name' in conditions:
            processes = conditions['process_name']
            if isinstance(processes, str):
                processes = [processes]
            event_process = event.get('process_name', '').lower()
            if not any(p.lower() in event_process for p in processes):
                return False
        
        # Check command_line_contains
        if 'command_line_contains' in conditions:
            patterns = conditions['command_line_contains']
            if isinstance(patterns, str):
                patterns = [patterns]
            command_line = event.get('command_line', '').lower()
            if not any(pattern.lower() in command_line for pattern in patterns):
                return False
        
        # Check url_contains
        if 'url_contains' in conditions:
            patterns = conditions['url_contains']
            if isinstance(patterns, str):
                patterns = [patterns]
            url = event.get('url', '').lower()
            if not any(pattern.lower() in url for pattern in patterns):
                return False
        
        # Check status_code
        if 'status_code' in conditions:
            if event.get('status_code') != conditions['status_code']:
                return False
        
        # Check dst_port
        if 'dst_port' in conditions:
            ports = conditions['dst_port']
            if isinstance(ports, int):
                ports = [ports]
            if event.get('dst_port') not in ports:
                return False
        
        # Check bytes_sent threshold
        if 'bytes_sent_greater_than' in conditions:
            threshold = conditions['bytes_sent_greater_than']
            if event.get('bytes_sent', 0) <= threshold:
                return False
        
        return True
    
    def check_threshold_condition(self, event, rule):
        """Check if event triggers threshold-based rule"""
        conditions = rule['conditions']
        
        if 'threshold' not in conditions:
            return False
        
        threshold = conditions['threshold']
        count = threshold['count']
        timeframe = threshold['timeframe']
        group_by = threshold.get('group_by', 'source_ip')
        
        # Get grouping key
        group_key = event.get(group_by, 'unknown')
        cache_key = f"{rule['id']}:{group_key}"
        
        # Add event to cache
        current_time = datetime.now()
        self.event_cache[cache_key].append({
            'event': event,
            'timestamp': current_time
        })
        
        # Remove old events outside timeframe
        cutoff_time = current_time - timedelta(seconds=timeframe)
        self.event_cache[cache_key] = [
            item for item in self.event_cache[cache_key]
            if item['timestamp'] > cutoff_time
        ]
        
        # Check if threshold exceeded
        if len(self.event_cache[cache_key]) >= count:
            return True
        
        return False
    
    def evaluate_event(self, event):
        """Evaluate a single event against all rules"""
        triggered_alerts = []
        
        for rule in self.rules:
            try:
                conditions = rule['conditions']
                
                # Check simple conditions first
                if not self.check_simple_conditions(event, conditions):
                    continue
                
                # Check threshold conditions if present
                if 'threshold' in conditions:
                    if not self.check_threshold_condition(event, rule):
                        continue
                
                # Rule matched! Create alert
                alert = self.create_alert(rule, event)
                triggered_alerts.append(alert)
                
            except Exception as e:
                print(f"{Fore.YELLOW}[!] Error evaluating rule {rule.get('name', 'unknown')}: {e}{Style.RESET_ALL}")
        
        return triggered_alerts
    
    def create_alert(self, rule, event):
        """Create alert from triggered rule"""
        alert = {
            'alert_id': f"{rule['id']}_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().isoformat(),
            'rule_id': rule['id'],
            'rule_name': rule['name'],
            'severity': rule['severity'],
            'category': rule.get('category', 'Unknown'),
            'description': rule['description'],
            'mitre_attack': rule.get('mitre_attack', 'N/A'),
            'triggered_by': {
                'event_type': event.get('event_type'),
                'source_ip': event.get('source_ip'),
                'username': event.get('username'),
                'timestamp': event.get('timestamp')
            },
            'raw_event': event
        }
        
        self.alerts.append(alert)
        return alert
    
    def scan_recent_events(self, minutes=60):
        """Scan recent events from Elasticsearch"""
        if not self.es:
            print(f"{Fore.RED}[!] Elasticsearch not available{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.CYAN}[*] Scanning events from last {minutes} minutes...{Style.RESET_ALL}")
        
        # Query for recent events
        query = {
            "query": {
                "range": {
                    "timestamp": {
                        "gte": f"now-{minutes}m"
                    }
                }
            },
            "size": 10000,
            "sort": [{"timestamp": "desc"}]
        }
        
        try:
            result = self.es.search(index="bluesentinel-logs", body=query)
            events = [hit['_source'] for hit in result['hits']['hits']]
            
            print(f"{Fore.GREEN}[+] Retrieved {len(events)} events{Style.RESET_ALL}")
            
            # Evaluate each event
            total_alerts = 0
            for event in events:
                alerts = self.evaluate_event(event)
                total_alerts += len(alerts)
                
                # Display alerts immediately
                for alert in alerts:
                    self.display_alert(alert)
            
            print(f"\n{Fore.GREEN}[+] Scan complete. Generated {total_alerts} alerts{Style.RESET_ALL}")
            
        except Exception as e:
            print(f"{Fore.RED}[!] Error scanning events: {e}{Style.RESET_ALL}")
    
    def display_alert(self, alert):
        """Display alert to console"""
        severity_colors = {
            'CRITICAL': Fore.RED,
            'HIGH': Fore.YELLOW,
            'MEDIUM': Fore.CYAN,
            'LOW': Fore.BLUE
        }
        
        color = severity_colors.get(alert['severity'], Fore.WHITE)
        
        print(f"\n{color}{'='*70}")
        print(f"🚨 SECURITY ALERT - {alert['severity']}")
        print(f"{'='*70}{Style.RESET_ALL}")
        print(f"Alert ID: {alert['alert_id']}")
        print(f"Rule: {alert['rule_name']} ({alert['rule_id']})")
        print(f"Category: {alert['category']}")
        print(f"MITRE ATT&CK: {alert['mitre_attack']}")
        print(f"Description: {alert['description']}")
        print(f"\nTriggered By:")
        for key, value in alert['triggered_by'].items():
            if value:
                print(f"  {key}: {value}")
        print(f"{color}{'='*70}{Style.RESET_ALL}")
    
    def save_alerts(self, output_file="alerts/alerts.json"):
        """Save alerts to file"""
        # Ensure alerts directory exists
        os.makedirs("alerts", exist_ok=True)
        
        try:
            # Append to file
            with open(output_file, 'a') as f:
                for alert in self.alerts:
                    f.write(json.dumps(alert) + '\n')
            
            print(f"{Fore.GREEN}[+] Saved {len(self.alerts)} alerts to {output_file}{Style.RESET_ALL}")
            self.alerts = []  # Clear alerts after saving
        except Exception as e:
            print(f"{Fore.RED}[!] Error saving alerts: {e}{Style.RESET_ALL}")
    
    def get_alert_summary(self):
        """Generate alert summary statistics"""
        if not self.alerts:
            print(f"{Fore.YELLOW}[*] No alerts to summarize{Style.RESET_ALL}")
            return
        
        # Count by severity
        severity_counts = defaultdict(int)
        category_counts = defaultdict(int)
        
        for alert in self.alerts:
            severity_counts[alert['severity']] += 1
            category_counts[alert['category']] += 1
        
        print(f"\n{Fore.CYAN}Alert Summary:{Style.RESET_ALL}")
        print(f"Total Alerts: {len(self.alerts)}")
        
        print(f"\nBy Severity:")
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_counts.get(severity, 0)
            if count > 0:
                print(f"  {severity}: {count}")
        
        print(f"\nBy Category:")
        for category, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"  {category}: {count}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='BlueSentinel Detection Rule Engine')
    parser.add_argument('--rules', default='config/detection_rules.yaml', help='Path to rules file')
    parser.add_argument('--scan', type=int, default=60, help='Scan events from last N minutes')
    parser.add_argument('--continuous', action='store_true', help='Run continuously (not implemented yet)')
    
    args = parser.parse_args()
    
    print(f"{Fore.CYAN}{'='*70}")
    print("BlueSentinel Detection Engine")
    print(f"{'='*70}{Style.RESET_ALL}\n")
    
    # Initialize engine
    engine = RuleEngine(rules_file=args.rules)
    
    # Scan events
    engine.scan_recent_events(minutes=args.scan)
    
    # Show summary
    engine.get_alert_summary()
    
    # Save alerts
    engine.save_alerts()


if __name__ == "__main__":
    main()