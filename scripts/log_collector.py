#!/usr/bin/env python3
"""
BlueSentinel Log Collector
Ingests logs into Elasticsearch for analysis
"""

import json
import glob
from elasticsearch import Elasticsearch, helpers
from datetime import datetime
from colorama import Fore, Style, init
import sys

init(autoreset=True)

class LogCollector:
    def __init__(self, es_host="localhost", es_port=9200):
        self.es_host = es_host
        self.es_port = es_port
        self.index_name = "bluesentinel-logs"
        
        try:
            self.es = Elasticsearch([f"http://{es_host}:{es_port}"])
            if not self.es.ping():
                print(f"{Fore.RED}[!] Cannot connect to Elasticsearch at {es_host}:{es_port}{Style.RESET_ALL}")
                print(f"{Fore.YELLOW}[*] Make sure Elasticsearch is running!{Style.RESET_ALL}")
                sys.exit(1)
            print(f"{Fore.GREEN}[+] Connected to Elasticsearch{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error connecting to Elasticsearch: {e}{Style.RESET_ALL}")
            sys.exit(1)
    
    def create_index_template(self):
        """Create index template with proper mappings"""
        template = {
            "index_patterns": ["bluesentinel-*"],
            "template": {
                "settings": {
                    "number_of_shards": 1,
                    "number_of_replicas": 0
                },
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                        "event_type": {"type": "keyword"},
                        "event_id": {"type": "keyword"},
                        "source_ip": {"type": "ip"},
                        "dst_ip": {"type": "ip"},
                        "username": {"type": "keyword"},
                        "status": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "process_name": {"type": "keyword"},
                        "url": {"type": "text"},
                        "status_code": {"type": "integer"},
                        "alert": {"type": "boolean"},
                        "alert_name": {"type": "keyword"}
                    }
                }
            }
        }
        
        try:
            self.es.indices.put_index_template(name="bluesentinel-template", body=template)
            print(f"{Fore.GREEN}[+] Index template created{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.YELLOW}[*] Template might already exist: {e}{Style.RESET_ALL}")
    
    def read_json_logs(self, filepath):
        """Read JSON logs from file"""
        events = []
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    if line.strip():
                        events.append(json.loads(line))
            return events
        except Exception as e:
            print(f"{Fore.RED}[!] Error reading {filepath}: {e}{Style.RESET_ALL}")
            return []
    
    def prepare_bulk_data(self, events):
        """Prepare data for bulk indexing"""
        actions = []
        for event in events:
            # Add ingestion timestamp
            event['ingestion_time'] = datetime.now().isoformat()
            
            # Ensure timestamp is in correct format
            if 'timestamp' in event:
                try:
                    # Parse and reformat if needed
                    dt = datetime.strptime(event['timestamp'], "%Y-%m-%d %H:%M:%S")
                    event['@timestamp'] = dt.isoformat()
                except:
                    event['@timestamp'] = datetime.now().isoformat()
            
            action = {
                "_index": self.index_name,
                "_source": event
            }
            actions.append(action)
        
        return actions
    
    def ingest_logs(self, log_directory="logs"):
        """Ingest all logs from directory"""
        print(f"\n{Fore.YELLOW}{'='*60}")
        print("BlueSentinel Log Collector")
        print(f"{'='*60}{Style.RESET_ALL}\n")
        
        # Find all JSON log files
        log_files = glob.glob(f"{log_directory}/**/*.json", recursive=True)
        
        if not log_files:
            print(f"{Fore.RED}[!] No log files found in {log_directory}{Style.RESET_ALL}")
            return
        
        print(f"{Fore.CYAN}[*] Found {len(log_files)} log files{Style.RESET_ALL}")
        
        total_events = 0
        
        for log_file in log_files:
            print(f"\n{Fore.CYAN}[*] Processing: {log_file}{Style.RESET_ALL}")
            
            # Read events
            events = self.read_json_logs(log_file)
            if not events:
                continue
            
            print(f"    └─ Events found: {len(events)}")
            
            # Prepare bulk data
            actions = self.prepare_bulk_data(events)
            
            # Bulk index
            try:
                success, failed = helpers.bulk(self.es, actions, stats_only=True)
                print(f"{Fore.GREEN}    └─ Indexed: {success} events{Style.RESET_ALL}")
                if failed:
                    print(f"{Fore.RED}    └─ Failed: {failed} events{Style.RESET_ALL}")
                total_events += success
            except Exception as e:
                print(f"{Fore.RED}    └─ Error: {e}{Style.RESET_ALL}")
        
        print(f"\n{Fore.GREEN}{'='*60}")
        print(f"✅ Total events indexed: {total_events}")
        print(f"{'='*60}{Style.RESET_ALL}\n")
        
        # Show index stats
        self.show_index_stats()
    
    def show_index_stats(self):
        """Display index statistics"""
        try:
            stats = self.es.cat.indices(index=self.index_name, format="json")
            if stats:
                stat = stats[0]
                print(f"{Fore.CYAN}Index Statistics:{Style.RESET_ALL}")
                print(f"  Index: {stat['index']}")
                print(f"  Documents: {stat['docs.count']}")
                print(f"  Size: {stat['store.size']}")
                print(f"  Health: {stat['health']}")
        except Exception as e:
            print(f"{Fore.YELLOW}[*] Could not retrieve stats: {e}{Style.RESET_ALL}")
    
    def verify_data(self):
        """Verify data was ingested correctly"""
        print(f"\n{Fore.CYAN}[*] Verifying data...{Style.RESET_ALL}\n")
        
        # Count by event type
        query = {
            "size": 0,
            "aggs": {
                "event_types": {
                    "terms": {"field": "event_type", "size": 20}
                }
            }
        }
        
        try:
            result = self.es.search(index=self.index_name, body=query)
            buckets = result['aggregations']['event_types']['buckets']
            
            print(f"{Fore.GREEN}Events by type:{Style.RESET_ALL}")
            for bucket in buckets:
                print(f"  {bucket['key']}: {bucket['doc_count']}")
            
            # Sample events
            print(f"\n{Fore.GREEN}Sample events:{Style.RESET_ALL}")
            sample = self.es.search(index=self.index_name, size=3)
            for i, hit in enumerate(sample['hits']['hits'], 1):
                source = hit['_source']
                print(f"\n  Event {i}:")
                print(f"    Type: {source.get('event_type', 'N/A')}")
                print(f"    Time: {source.get('timestamp', 'N/A')}")
                if 'source_ip' in source:
                    print(f"    Source IP: {source['source_ip']}")
                if 'username' in source:
                    print(f"    Username: {source['username']}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error verifying data: {e}{Style.RESET_ALL}")
    
    def clear_index(self):
        """Clear all data from index (for testing)"""
        try:
            response = input(f"{Fore.YELLOW}Are you sure you want to delete all data? (yes/no): {Style.RESET_ALL}")
            if response.lower() == 'yes':
                self.es.indices.delete(index=self.index_name, ignore=[404])
                print(f"{Fore.GREEN}[+] Index cleared{Style.RESET_ALL}")
            else:
                print(f"{Fore.CYAN}[*] Operation cancelled{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='BlueSentinel Log Collector')
    parser.add_argument('--logs', default='logs', help='Log directory path')
    parser.add_argument('--host', default='localhost', help='Elasticsearch host')
    parser.add_argument('--port', type=int, default=9200, help='Elasticsearch port')
    parser.add_argument('--clear', action='store_true', help='Clear index before ingesting')
    parser.add_argument('--verify', action='store_true', help='Only verify existing data')
    
    args = parser.parse_args()
    
    # Initialize collector
    collector = LogCollector(es_host=args.host, es_port=args.port)
    
    if args.verify:
        collector.verify_data()
        return
    
    # Create index template
    collector.create_index_template()
    
    # Clear index if requested
    if args.clear:
        collector.clear_index()
    
    # Ingest logs
    collector.ingest_logs(args.logs)
    
    # Verify
    collector.verify_data()


if __name__ == "__main__":
    main()