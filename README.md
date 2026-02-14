# 🛡️ BlueSentinel - Enterprise SIEM Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/flask-3.0.0-green.svg)](https://flask.palletsprojects.com/)
[![Elasticsearch](https://img.shields.io/badge/elasticsearch-8.x-yellow.svg)](https://www.elastic.co/)

> A comprehensive Security Information and Event Management (SIEM) system built for real-time threat detection, incident response, and security monitoring.

## 🌟 Overview

**BlueSentinel** is an open-source SIEM platform designed for Security Operations Centers (SOCs) and blue team operations. It provides enterprise-grade security monitoring, automated threat detection, and incident response capabilities.

### ✨ Key Features

- 🔐 **User Authentication** - Role-based access control (Admin/Analyst)
- 🎨 **Dark/Light Theme** - Customizable interface for extended monitoring
- 🚨 **Real-time Threat Detection** - 15+ detection rules aligned with MITRE ATT&CK
- 📊 **Interactive Dashboard** - Live security event monitoring and visualization
- 📄 **PDF Report Generation** - Professional security reports on-demand
- 📋 **Incident Response Playbooks** - Pre-built IR procedures
- 🎯 **Threat Intelligence** - IP reputation and malicious actor tracking
- 📧 **Email Alerting** - Configurable SMTP notifications
- 🔍 **Advanced Search** - Full-text event search and filtering
- 📈 **Event Timeline** - 24-hour visual analytics

## 🎯 Use Cases

- **Security Operations Centers (SOC)** - Monitor and respond to security incidents
- **Blue Team Operations** - Defensive security monitoring and analysis
- **Threat Hunting** - Proactive threat detection and investigation
- **Compliance Monitoring** - Track security events for audit requirements
- **Security Training** - Learn SIEM operations in a safe environment

## 🎨 Screenshots

### Login Page
![Login Page](screenshots/login.png)

### Dashboard - Dark Theme
![Dashboard Dark](screenshots/dashboard-dark.png)

### Dashboard - Light Theme
![Dashboard Light](screenshots/dashboard-light.png)

### Security Alerts
![Alerts](screenshots/alerts.png)

### Incident Response Playbooks
![Playbooks](screenshots/playbooks.png)

### Threat Intelligence
![Threat Intel](screenshots/threat-intel.png)

## 🚀 Quick Start

### Prerequisites

- Python 3.11 or higher
- Java 17+ (for Elasticsearch)
- 8GB RAM minimum
- 20GB free disk space
- Windows 10/11, Linux, or macOS

### Installation
```bash
# 1. Clone the repository
git clone https://github.com/YOUR-USERNAME/bluesentinel.git
cd bluesentinel

# 2. Set up Python environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 3. Download Elasticsearch from https://www.elastic.co/downloads/elasticsearch
# Extract to C:\elasticsearch (Windows) or /opt/elasticsearch (Linux)

# 4. Configure Elasticsearch memory (edit config/jvm.options)
-Xms2g
-Xmx2g

# 5. Start Elasticsearch
cd C:\elasticsearch\bin
elasticsearch.bat  # Windows
# ./elasticsearch  # Linux/Mac

# 6. Generate sample security data
python scripts/log_generator.py

# 7. Ingest data into Elasticsearch
python scripts/log_collector.py --logs logs

# 8. Run detection engine
python detections/rule_engine.py --scan 1440

# 9. Start the dashboard
python dashboard/app.py

# 10. Access dashboard at http://localhost:5000
# Login: admin / admin123
```

## 📊 Detection Rules

BlueSentinel includes **15+ pre-built detection rules**:

| Category | Examples | MITRE ATT&CK |
|----------|----------|--------------|
| Credential Access | Brute force attacks, password spraying | T1110 |
| Privilege Escalation | Admin login after failures | T1078.002 |
| Execution | Mimikatz, PowerShell encoded commands | T1003, T1059 |
| Web Attacks | SQL injection, XSS, path traversal | T1190 |
| Network Anomalies | Suspicious ports, large transfers | T1071, T1041 |

All rules are mapped to the **MITRE ATT&CK** framework.

## 🔧 Configuration

### Detection Rules

Edit `config/detection_rules.yaml`:
```yaml
- name: "Custom Detection Rule"
  id: "CUSTOM001"
  severity: "HIGH"
  description: "Detects specific threat pattern"
  category: "Credential Access"
  enabled: true
  conditions:
    event_type: "Windows Security"
    event_id: "4625"
    threshold:
      count: 5
      timeframe: 300
      group_by: "source_ip"
  action: "alert"
  mitre_attack: "T1110"
```

### Email Alerts

Configure in Settings (Admin only) or edit `config/app_config.yaml`:
```yaml
email:
  enabled: true
  smtp_server: smtp.gmail.com
  smtp_port: 587
  from_email: alerts@yourdomain.com
  to_emails:
    - soc@company.com
```

## 📁 Project Structure
```
bluesentinel/
├── dashboard/              # Web application
│   ├── app.py             # Flask backend
│   └── templates/         # HTML templates
├── detections/            # Detection engine
│   └── rule_engine.py     # Rule processing
├── scripts/               # Utilities
│   ├── log_generator.py   # Generate test data
│   └── log_collector.py   # Ingest logs
├── config/                # Configuration
│   ├── detection_rules.yaml
│   ├── playbooks.yaml
│   └── users.json
├── screenshots/           # Project screenshots
├── requirements.txt       # Dependencies
└── README.md             # This file
```

## 🧪 Testing
```bash
# Generate test security events
python scripts/log_generator.py

# Ingest into Elasticsearch
python scripts/log_collector.py --logs logs

# Run detection and generate alerts
python detections/rule_engine.py --scan 1440
```

## 🔒 Security Considerations

- Change default passwords immediately
- Enable HTTPS for production deployment
- Enable Elasticsearch security (xpack.security)
- Restrict network access to port 9200
- Regular backups of Elasticsearch data
- Keep dependencies updated

## 📈 Performance

- Handles 10,000+ events/hour on 8GB RAM
- Sub-second search for most queries
- Real-time alerting with minimal latency
- Optimized for single-node Elasticsearch

## 🛣️ Roadmap

- [ ] Machine Learning anomaly detection
- [ ] Additional log source connectors (Sysmon, Zeek)
- [ ] Multi-node Elasticsearch clustering
- [ ] Advanced correlation rules
- [ ] SOAR platform integration
- [ ] Mobile app for alerts

## 🤝 Contributing

Contributions welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## 📝 License

This project is licensed under the MIT License - see [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **MITRE ATT&CK** framework for threat categorization
- **Elastic** for Elasticsearch
- **OWASP** for web security guidance

**👤 Author**

Mohammed Bilaal Arham

CyberSecurity AI-Assisted Detection & Response Engineer

GitHub: https://github.com/arham786-afg

📧 Email: mbarham786@gmail.com

💼 LinkedIn:  https://www.linkedin.com/in/mb-arham

🌐 Portfolio: [Arham Portfolio.com](https://arhamportfolio-sand.vercel.app)

## ⚠️ Disclaimer

This tool is for **educational and authorized security testing only**. Always obtain proper authorization before monitoring any systems. The authors are not responsible for misuse.

---

**Built with ❤️ for the Blue Team community**

⭐ Star this repo if you find it useful!
```
