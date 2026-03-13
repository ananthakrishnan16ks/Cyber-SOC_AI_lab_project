# 🔐 SOC AI Lab — Home Security Operations Center

A fully containerized, AI-powered Security Operations Center (SOC) lab for learning threat detection, log analysis, and incident response — built with Docker, Elastic Stack, and an LLM-powered analyst bot.

![Architecture](docs/architecture.png)

---

## 🧱 Architecture

```
Kali Linux (Attacker)
        │
        ▼
   Nginx Proxy  ──── access.log
        │                │
        ▼                ▼
  OWASP Juice Shop    Filebeat
  (Vulnerable Target)    │
                         ▼
                      Logstash  (grok, geoip, tagging)
                         │
                         ▼
                   Elasticsearch
                    /          \
                Kibana        SOC Bot (AI Analyst)
            (Dashboard)      Groq LLaMA 3.3 70B
```

**Attack flow:** Kali launches attacks → Nginx logs every request → Filebeat ships to Logstash → Parsed & tagged → Stored in Elasticsearch → SOC Bot queries logs and uses AI to detect threats.

---

## 🛠️ Stack

| Service | Role |
|---|---|
| `juice-shop` | OWASP Juice Shop — deliberately vulnerable target app |
| `kali-linux` | Attacker machine — accessible in browser via noVNC |
| `elasticsearch` | Log storage and search backend |
| `kibana` | Log visualization and dashboards |
| `logstash` | Log parsing pipeline (grok, geoip, attack tagging) |
| `filebeat` | Ships nginx logs → logstash |
| `nginx` | Reverse proxy in front of Juice Shop + access logging |
| `soc-bot` | AI analyst — queries ES logs, uses LLM to classify threats |

---

## 🚀 Quick Start

### Prerequisites
- Docker + Docker Compose
- 8GB+ RAM recommended (Elasticsearch is memory-hungry)
- A free [Groq API key](https://console.groq.com)

### 1. Clone the repo

```bash
git clone https://github.com/YOUR_USERNAME/soc-ai-lab.git
cd soc-ai-lab
```

### 2. Set your API key

```bash
cp .env.example .env
# Edit .env and add your Groq API key
```

### 3. Start the lab

```bash
docker compose up -d
```

### 4. Wait ~60 seconds, then open:

| Service | URL |
|---|---|
| Juice Shop (target) | http://localhost:80 |
| Kali Linux (attacker) | http://localhost:6080 |
| Kibana (dashboards) | http://localhost:5601 |
| SOC Bot API | http://localhost:5000 |

---

## ⚔️ Attack & Detect

### Step 1 — Launch attacks from Kali
Open `http://localhost:6080` in your browser to access the Kali desktop.
Attack Juice Shop at `http://juice-shop:3000` (internal) or `http://nginx-proxy:80`.

### Step 2 — Try these attacks on Juice Shop

**SQL Injection (Login bypass)**
```
Email:    ' OR 1=1--
Password: anything
```

**XSS (Search bar)**
```html
<iframe src="javascript:alert('xss')">
```

**Path Traversal**
```
http://localhost/assets/public/images/../../../../etc/passwd
```

**Exposed API**
```bash
curl http://localhost/api/Users
```

**Exposed FTP**
```
http://localhost/ftp
```

### Step 3 — Analyze with the SOC Bot

```bash
# Send a log line for AI analysis
curl -X POST http://localhost:5000/analyze \
  -H "Content-Type: application/json" \
  -d '{"log": "192.168.1.1 - - [10/Jun/2025:10:00:00 +0000] \"GET /rest/user/login?email=admin@juice-sh.op%27-- HTTP/1.1\" 200 1337"}'
```

**Example AI response:**
```json
{
  "alert": true,
  "severity": "CRITICAL",
  "attack_type": "SQL Injection - Authentication Bypass",
  "attacker_ip": "192.168.1.1",
  "target_endpoint": "/rest/user/login",
  "description": "Classic SQL injection bypass using comment sequence to nullify password check. Attacker is targeting the login endpoint to gain unauthorized admin access.",
  "recommendation": "Block IP immediately. Review auth logs for successful logins from this IP. Implement WAF rule for comment sequences in login params.",
  "confidence": "HIGH",
  "mitre_tactic": "Initial Access",
  "mitre_technique": "T1190"
}
```

### Step 4 — View in Kibana
1. Open `http://localhost:5601`
2. Go to **Discover**
3. Create index pattern: `juiceshop-raw-*`
4. Filter by tags: `sqli_suspect`, `xss_suspect`, `traversal_suspect`

---

## 📁 Project Structure

```
soc-ai-lab/
├── docker-compose.yml
├── .env.example
├── README.md
│
├── socbot/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app.py                  # Flask AI analyst service
│
├── logstash/
│   └── pipeline/
│       └── juiceshop.conf      # Grok parsing + attack tagging
│
├── filebeat/
│   └── filebeat.yml            # Log shipping config
│
├── nginx/
│   ├── nginx.conf              # Reverse proxy + access logging
│   └── logs/                   # Nginx logs (gitignored)
│
└── docs/
    └── architecture.png
```

---

## 🤖 SOC Bot API

| Endpoint | Method | Description |
|---|---|---|
| `/analyze` | POST | Analyze a single log line with AI |
| `/health` | GET | Health check + ES connection status |

**POST /analyze**
```json
// Request
{ "log": "<nginx access log line>" }

// Response
{
  "alert": true,
  "severity": "HIGH",
  "attack_type": "XSS",
  "attacker_ip": "...",
  "target_endpoint": "...",
  "description": "...",
  "recommendation": "...",
  "confidence": "HIGH",
  "mitre_tactic": "...",
  "mitre_technique": "T1059.007"
}
```

---

## 🔍 Logstash Detection Tags

Logstash automatically tags suspicious requests before storing them:

| Tag | Pattern Matched |
|---|---|
| `sqli_suspect` | SELECT, UNION, OR 1=1, `--`, quotes |
| `xss_suspect` | `<script>`, onerror, alert(), document.cookie |
| `traversal_suspect` | `../`, `/etc/passwd`, `/windows/system32` |
| `cmdi_suspect` | `;ls`, `\|id`, backtick commands |
| `recon_suspect` | `.env`, `.git`, `wp-admin`, `phpinfo` |
| `auth_failure` | HTTP 401/403 responses |
| `server_error` | HTTP 5xx responses |

---

## 🎯 MITRE ATT&CK Coverage

This lab covers detection of techniques across:
- **Initial Access** — T1190 Exploit Public-Facing Application
- **Credential Access** — T1110 Brute Force, T1212 Auth Bypass
- **Discovery** — T1083 File & Directory Discovery
- **Execution** — T1059 Command & Scripting Interpreter
- **Exfiltration** — T1041 (via API abuse)

---

## 💡 What You'll Learn

- Building a real SOC data pipeline end to end
- How attacks look in HTTP access logs
- Grok parsing and log enrichment with Logstash
- AI-assisted threat analysis and MITRE ATT&CK mapping
- Prompt engineering for security use cases
- Kibana dashboards for threat visualization

---

## 🔧 Troubleshooting

**Containers not starting?**
```bash
docker compose ps
docker compose logs elasticsearch
```

**Elasticsearch needs more memory?**
```yaml
# In docker-compose.yml, adjust:
ES_JAVA_OPTS=-Xms1g -Xmx1g  # lower if <8GB RAM
```

**Juice Shop not accessible?**
```bash
# Check nginx is running
docker compose logs nginx
# Confirm juice-shop is healthy
docker compose logs juiceshop
```

---

## 📜 License

MIT — free to use, learn from, and extend.

---

## 🙏 Credits

Built with:
- [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) — vulnerable target
- [Elastic Stack](https://www.elastic.co/) — log pipeline
- [Groq](https://groq.com/) — LLM inference (LLaMA 3.3 70B)
- [Claude](https://claude.ai/) — AI co-engineer for this build
