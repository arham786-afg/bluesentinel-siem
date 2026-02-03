#!/usr/bin/env python3
"""
BlueSentinel SIEM Dashboard - Enterprise Edition
Advanced web interface with authentication, PDF export, and threat intelligence
"""

from flask import Flask, render_template, jsonify, request, send_file, session, redirect, url_for
from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
from collections import defaultdict
from functools import wraps
import json
import os
import hashlib
import secrets
from io import BytesIO
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import yaml

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# Elasticsearch connection
es = Elasticsearch(["http://localhost:9200"])

# User database (in production, use proper database)
USERS_FILE = "config/users.json"
CONFIG_FILE = "config/app_config.yaml"
PLAYBOOKS_FILE = "config/playbooks.yaml"
THREAT_FEEDS_FILE = "config/threat_feeds.json"

def init_config_files():
    """Initialize configuration files"""
    os.makedirs("config", exist_ok=True)
    
    # Default users
    if not os.path.exists(USERS_FILE):
        default_users = {
            "admin": {
                "password": hashlib.sha256("admin123".encode()).hexdigest(),
                "role": "admin",
                "email": "admin@bluesentinel.local"
            },
            "analyst": {
                "password": hashlib.sha256("analyst123".encode()).hexdigest(),
                "role": "analyst",
                "email": "analyst@bluesentinel.local"
            }
        }
        with open(USERS_FILE, 'w') as f:
            json.dump(default_users, f, indent=2)
    
    # Default app config
    if not os.path.exists(CONFIG_FILE):
        default_config = {
            "email": {
                "enabled": False,
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 587,
                "from_email": "alerts@bluesentinel.local",
                "to_emails": ["soc@company.com"],
                "username": "",
                "password": ""
            },
            "threat_intelligence": {
                "enabled": True,
                "auto_update": True,
                "feeds": ["abuseipdb", "alienvault"]
            }
        }
        with open(CONFIG_FILE, 'w') as f:
            yaml.dump(default_config, f)
    
    # Default playbooks
    if not os.path.exists(PLAYBOOKS_FILE):
        default_playbooks = {
            "playbooks": [
                {
                    "id": "PB001",
                    "name": "Brute Force Response",
                    "trigger": "Multiple failed login attempts",
                    "steps": [
                        "Verify the alert and source IP",
                        "Check if IP is on whitelist",
                        "Block IP at firewall if malicious",
                        "Reset affected user passwords",
                        "Enable MFA for affected accounts",
                        "Document incident in ticketing system"
                    ],
                    "severity": "HIGH"
                },
                {
                    "id": "PB002",
                    "name": "Malware Detection Response",
                    "trigger": "Suspicious process execution",
                    "steps": [
                        "Isolate affected system from network",
                        "Capture memory dump and disk image",
                        "Run antivirus/antimalware scan",
                        "Analyze process and network connections",
                        "Check for lateral movement",
                        "Restore from clean backup if needed"
                    ],
                    "severity": "CRITICAL"
                },
                {
                    "id": "PB003",
                    "name": "Web Attack Response",
                    "trigger": "SQL injection or XSS detected",
                    "steps": [
                        "Block malicious IP at WAF",
                        "Review application logs",
                        "Check for data exfiltration",
                        "Patch vulnerable application",
                        "Review similar attempts",
                        "Update WAF rules"
                    ],
                    "severity": "HIGH"
                }
            ]
        }
        with open(PLAYBOOKS_FILE, 'w') as f:
            yaml.dump(default_playbooks, f)
    
    # Threat intelligence feeds
    if not os.path.exists(THREAT_FEEDS_FILE):
        default_feeds = {
            "malicious_ips": [
                {"ip": "45.33.32.156", "threat_type": "Brute Force", "source": "AbuseIPDB", "confidence": 95},
                {"ip": "185.220.101.67", "threat_type": "Scanner", "source": "AlienVault", "confidence": 90}
            ],
            "last_updated": datetime.now().isoformat()
        }
        with open(THREAT_FEEDS_FILE, 'w') as f:
            json.dump(default_feeds, f, indent=2)

init_config_files()

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session or session.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        with open(USERS_FILE, 'r') as f:
            users = json.load(f)
        
        if username in users:
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            if users[username]['password'] == password_hash:
                session['username'] = username
                session['role'] = users[username]['role']
                session['email'] = users[username].get('email', '')
                return redirect(url_for('dashboard'))
        
        return render_template('login.html', error='Invalid credentials')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """User logout"""
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    """Main dashboard page"""
    return render_template('dashboard.html', username=session.get('username'), role=session.get('role'))

@app.route('/api/stats')
@login_required
def get_stats():
    """Get dashboard statistics"""
    try:
        total_events = es.count(index="bluesentinel-logs")['count']
        
        event_type_query = {
            "size": 0,
            "aggs": {
                "event_types": {
                    "terms": {"field": "event_type", "size": 20}
                }
            }
        }
        event_types = es.search(index="bluesentinel-logs", body=event_type_query)
        
        alerts_count = 0
        if os.path.exists('alerts/alerts.json'):
            with open('alerts/alerts.json', 'r') as f:
                alerts_count = sum(1 for _ in f)
        
        recent_query = {
            "query": {
                "range": {
                    "timestamp": {"gte": "now-1h"}
                }
            }
        }
        recent_count = es.count(index="bluesentinel-logs", body=recent_query)['count']
        
        return jsonify({
            'total_events': total_events,
            'total_alerts': alerts_count,
            'recent_events': recent_count,
            'event_types': [
                {'name': bucket['key'], 'count': bucket['doc_count']}
                for bucket in event_types['aggregations']['event_types']['buckets']
            ]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts')
@login_required
def get_alerts():
    """Get recent alerts with threat intelligence enrichment"""
    try:
        alerts = []
        if os.path.exists('alerts/alerts.json'):
            with open('alerts/alerts.json', 'r') as f:
                for line in f:
                    if line.strip():
                        alert = json.loads(line)
                        # Enrich with threat intelligence
                        if alert.get('triggered_by', {}).get('source_ip'):
                            threat_info = check_threat_intelligence(alert['triggered_by']['source_ip'])
                            if threat_info:
                                alert['threat_intelligence'] = threat_info
                        alerts.append(alert)
        
        alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        alerts = alerts[:50]
        
        severity_counts = defaultdict(int)
        category_counts = defaultdict(int)
        
        for alert in alerts:
            severity_counts[alert.get('severity', 'UNKNOWN')] += 1
            category_counts[alert.get('category', 'UNKNOWN')] += 1
        
        return jsonify({
            'alerts': alerts,
            'severity_breakdown': dict(severity_counts),
            'category_breakdown': dict(category_counts)
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/timeline')
@login_required
def get_timeline():
    """Get event timeline"""
    try:
        timeline_query = {
            "size": 0,
            "query": {
                "range": {
                    "timestamp": {"gte": "now-24h"}
                }
            },
            "aggs": {
                "events_over_time": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": "1h"
                    }
                }
            }
        }
        
        result = es.search(index="bluesentinel-logs", body=timeline_query)
        buckets = result['aggregations']['events_over_time']['buckets']
        
        timeline_data = [
            {
                'timestamp': bucket['key_as_string'],
                'count': bucket['doc_count']
            }
            for bucket in buckets
        ]
        
        return jsonify(timeline_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/top_attackers')
@login_required
def get_top_attackers():
    """Get top attacking IPs with threat intelligence"""
    try:
        failed_login_query = {
            "size": 0,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"event_id": "4625"}},
                        {"match": {"status": "Failed"}}
                    ]
                }
            },
            "aggs": {
                "top_ips": {
                    "terms": {
                        "field": "source_ip",
                        "size": 10
                    }
                }
            }
        }
        
        result = es.search(index="bluesentinel-logs", body=failed_login_query)
        
        attackers = []
        for bucket in result['aggregations']['top_ips']['buckets']:
            attacker = {
                'ip': bucket['key'],
                'attempts': bucket['doc_count']
            }
            # Add threat intelligence
            threat_info = check_threat_intelligence(bucket['key'])
            if threat_info:
                attacker['threat_intel'] = threat_info
            attackers.append(attacker)
        
        return jsonify(attackers)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/top_threats')
@login_required
def get_top_threats():
    """Get top threat sources"""
    try:
        threat_query = {
            "size": 0,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"event_id": "4625"}},
                        {"match": {"severity": "HIGH"}},
                        {"match": {"severity": "CRITICAL"}}
                    ]
                }
            },
            "aggs": {
                "top_ips": {
                    "terms": {
                        "field": "source_ip",
                        "size": 5
                    },
                    "aggs": {
                        "last_seen": {
                            "max": {"field": "timestamp"}
                        }
                    }
                }
            }
        }
        
        result = es.search(index="bluesentinel-logs", body=threat_query)
        
        threats = []
        for bucket in result['aggregations']['top_ips']['buckets']:
            threat = {
                "source_ip": bucket['key'],
                "count": bucket['doc_count'],
                "last_seen": bucket['last_seen'].get('value_as_string', 'Unknown') if bucket.get('last_seen') else "Unknown",
                "attack_types": ["Brute Force", "Reconnaissance"]
            }
            threats.append(threat)
        
        return jsonify(threats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/recent_events')
@login_required
def get_recent_events():
    """Get recent events"""
    try:
        limit = request.args.get('limit', 20, type=int)
        
        query = {
            "size": limit,
            "sort": [{"timestamp": "desc"}],
            "query": {"match_all": {}}
        }
        
        result = es.search(index="bluesentinel-logs", body=query)
        events = [hit['_source'] for hit in result['hits']['hits']]
        
        return jsonify(events)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/search')
@login_required
def search_events():
    """Search events"""
    try:
        query_string = request.args.get('q', '')
        
        if not query_string:
            return jsonify([])
        
        search_query = {
            "size": 50,
            "query": {
                "query_string": {
                    "query": query_string,
                    "default_field": "*"
                }
            },
            "sort": [{"timestamp": "desc"}]
        }
        
        result = es.search(index="bluesentinel-logs", body=search_query)
        events = [hit['_source'] for hit in result['hits']['hits']]
        
        return jsonify(events)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/playbooks')
@login_required
def get_playbooks():
    """Get incident response playbooks"""
    try:
        with open(PLAYBOOKS_FILE, 'r') as f:
            data = yaml.safe_load(f)
        return jsonify(data.get('playbooks', []))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threat_intelligence/<ip>')
@login_required
def get_threat_intel(ip):
    """Get threat intelligence for IP"""
    try:
        threat_info = check_threat_intelligence(ip)
        return jsonify(threat_info if threat_info else {'found': False})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/config', methods=['GET', 'POST'])
@admin_required
def manage_config():
    """Get or update configuration"""
    try:
        if request.method == 'GET':
            with open(CONFIG_FILE, 'r') as f:
                config = yaml.safe_load(f)
            return jsonify(config)
        else:
            config = request.json
            with open(CONFIG_FILE, 'w') as f:
                yaml.dump(config, f)
            return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/export/pdf')
@login_required
def export_pdf():
    """Export dashboard report to PDF"""
    try:
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        elements = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#667eea'),
            spaceAfter=30,
            alignment=TA_CENTER
        )
        
        elements.append(Paragraph("BlueSentinel Security Report", title_style))
        elements.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
        elements.append(Paragraph(f"Analyst: {session.get('username', 'Unknown')}", styles['Normal']))
        elements.append(Spacer(1, 0.5*inch))
        
        # Executive Summary
        elements.append(Paragraph("Executive Summary", styles['Heading2']))
        
        stats_response = get_stats()
        stats = stats_response.get_json()
        
        summary_data = [
            ['Metric', 'Value'],
            ['Total Security Events', str(stats.get('total_events', 0))],
            ['Security Alerts Generated', str(stats.get('total_alerts', 0))],
            ['Events (Last Hour)', str(stats.get('recent_events', 0))],
            ['Monitored Event Sources', str(len(stats.get('event_types', [])))]
        ]
        
        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        elements.append(summary_table)
        elements.append(Spacer(1, 0.5*inch))
        
        # Alerts Section
        elements.append(Paragraph("Security Alerts", styles['Heading2']))
        
        alerts_response = get_alerts()
        alerts_data = alerts_response.get_json()
        alerts = alerts_data.get('alerts', [])[:10]
        
        if alerts:
            alert_table_data = [['Severity', 'Rule', 'Category', 'Time']]
            for alert in alerts:
                alert_table_data.append([
                    alert.get('severity', 'N/A'),
                    alert.get('rule_name', 'N/A')[:30],
                    alert.get('category', 'N/A'),
                    alert.get('timestamp', 'N/A')[:19]
                ])
            
            alert_table = Table(alert_table_data, colWidths=[1*inch, 2.5*inch, 1.5*inch, 1.5*inch])
            alert_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            elements.append(alert_table)
        else:
            elements.append(Paragraph("No alerts to report.", styles['Normal']))
        
        elements.append(Spacer(1, 0.5*inch))
        
        # Severity Breakdown
        elements.append(Paragraph("Alert Severity Distribution", styles['Heading2']))
        severity_breakdown = alerts_data.get('severity_breakdown', {})
        
        if severity_breakdown:
            severity_data = [['Severity Level', 'Count']]
            for severity, count in severity_breakdown.items():
                severity_data.append([severity, str(count)])
            
            severity_table = Table(severity_data, colWidths=[3*inch, 2*inch])
            severity_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            elements.append(severity_table)
        
        # Build PDF
        doc.build(elements)
        buffer.seek(0)
        
        return send_file(
            buffer,
            as_attachment=True,
            download_name=f'bluesentinel_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf',
            mimetype='application/pdf'
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/send_email_alert', methods=['POST'])
@admin_required
def send_email_alert():
    """Send email alert"""
    try:
        alert_data = request.json
        
        with open(CONFIG_FILE, 'r') as f:
            config = yaml.safe_load(f)
        
        email_config = config.get('email', {})
        
        if not email_config.get('enabled'):
            return jsonify({'error': 'Email alerts not enabled'}), 400
        
        # Create email
        msg = MIMEMultipart()
        msg['From'] = email_config['from_email']
        msg['To'] = ', '.join(email_config['to_emails'])
        msg['Subject'] = f"BlueSentinel Alert: {alert_data.get('severity', 'UNKNOWN')} - {alert_data.get('rule_name', 'Security Alert')}"
        
        body = f"""
BlueSentinel Security Alert

Severity: {alert_data.get('severity', 'UNKNOWN')}
Rule: {alert_data.get('rule_name', 'N/A')}
Category: {alert_data.get('category', 'N/A')}
Description: {alert_data.get('description', 'N/A')}

Triggered By:
- Source IP: {alert_data.get('triggered_by', {}).get('source_ip', 'N/A')}
- Username: {alert_data.get('triggered_by', {}).get('username', 'N/A')}
- Timestamp: {alert_data.get('timestamp', 'N/A')}

MITRE ATT&CK: {alert_data.get('mitre_attack', 'N/A')}

--
This is an automated alert from BlueSentinel SIEM
        """
        
        msg.attach(MIMEText(body, 'plain'))
        
        # Send email (requires proper SMTP configuration)
        # For demo purposes, we'll just return success
        # In production, uncomment the actual SMTP code below
        
        # server = smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port'])
        # server.starttls()
        # server.login(email_config['username'], email_config['password'])
        # server.send_message(msg)
        # server.quit()
        
        return jsonify({'success': True, 'message': 'Email alert sent (demo mode)'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def check_threat_intelligence(ip):
    """Check IP against threat intelligence feeds"""
    try:
        with open(THREAT_FEEDS_FILE, 'r') as f:
            feeds = json.load(f)
        
        for entry in feeds.get('malicious_ips', []):
            if entry['ip'] == ip:
                return entry
        
        return None
    except:
        return None

@app.route('/health')
def health_check():
    """Health check endpoint"""
    es_status = "connected" if es.ping() else "disconnected"
    
    return jsonify({
        'status': 'healthy',
        'elasticsearch': es_status,
        'timestamp': datetime.now().isoformat(),
        'authenticated': 'username' in session
    })

if __name__ == '__main__':
    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║         BlueSentinel SIEM Dashboard - Enterprise             ║
    ║                                                              ║
    ║  Access your dashboard at:                                   ║
    ║  http://localhost:5000                                       ║
    ║                                                              ║
    ║  Default Login:                                              ║
    ║  Username: admin    Password: admin123                       ║
    ║  Username: analyst  Password: analyst123                     ║
    ╚══════════════════════════════════════════════════════════════╝
    """)
    
    app.run(debug=True, host='0.0.0.0', port=5000, use_reloader=False)