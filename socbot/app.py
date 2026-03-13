from flask import Flask, request, jsonify
from flask_cors import CORS
from elasticsearch import Elasticsearch
from groq import Groq
import json, re, os, time
from datetime import datetime, timezone

app = Flask(__name__)
CORS(app)

# ── Groq setup ────────────────────────────────────────────
client = Groq(api_key=os.getenv("GROQ_API_KEY"))
MODEL = "llama-3.3-70b-versatile"

ES_HOST = os.getenv("ES_HOST", "http://elasticsearch:9200")

# ── Wait for Elasticsearch ────────────────────────────────
def get_es():
    for attempt in range(20):
        try:
            es = Elasticsearch(
                ES_HOST,
                verify_certs=False,
                ssl_show_warn=False)
            if es.ping():
                print(f"✅ Connected to Elasticsearch at {ES_HOST}")
                return es
        except Exception:
            pass
        print(f"⏳ Waiting for Elasticsearch... ({attempt+1}/20)")
        time.sleep(5)
    raise RuntimeError("Could not connect to Elasticsearch")

es = get_es()

SOC_PROMPT = """You are an elite SOC (Security Operations Center) analyst AI.
Analyze the provided web access log line from OWASP Juice Shop.

Detect attack patterns including:
- SQL Injection (SQLi)         - XSS (Cross-Site Scripting)
- Path Traversal / LFI         - Brute Force / Credential Stuffing
- Command Injection            - Reconnaissance / Scanning
- API Abuse / BOLA             - Authentication Bypass
- SSRF                         - Business Logic Abuse

Respond ONLY with valid JSON (no markdown, no preamble, no code fences):
{
  "alert": true or false,
  "severity": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW" or "INFO",
  "attack_type": "specific attack name or Normal Traffic",
  "attacker_ip": "extracted source IP",
  "target_endpoint": "the URL path targeted",
  "description": "2-3 sentence analyst-style explanation",
  "recommendation": "specific immediate action to take",
  "confidence": "HIGH" or "MEDIUM" or "LOW",
  "mitre_tactic": "MITRE ATT&CK tactic if applicable, else null",
  "mitre_technique": "MITRE ATT&CK technique ID if applicable, else null"
}"""

# ── Groq analysis ─────────────────────────────────────────
def analyze_with_groq(log_line: str) -> dict:
    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SOC_PROMPT},
            {"role": "user", "content": f"Analyze this log line:\n{log_line}"}
        ],
        temperature=0.1,
        max_tokens=1000
    )
    raw = response.choices[0].message.content.strip()
    raw = re.sub(r"^```json|^```|```$", "", raw, flags=re.MULTILINE).strip()
    return json.loads(raw)

# ── Write alert to Elasticsearch ─────────────────────────
def index_to_es(result: dict):
    es.index(
        index="soc-ai-alerts",
        document={
            **result,
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "lab": "homelab-juiceshop",
            "ai_model": MODEL
        }
    )

# ── Routes ────────────────────────────────────────────────
@app.route('/analyze', methods=['POST'])
def analyze():
    log_line = request.json.get("log", "").strip()
    if not log_line:
        return jsonify({"error": "empty log"}), 400
    try:
        result = analyze_with_groq(log_line)
        result["raw_log"] = log_line
        result["timestamp"] = datetime.now(timezone.utc).isoformat()

        if result.get("alert"):
            index_to_es(result)
            print(f"🚨 [{result.get('severity')}] {result.get('attack_type')} "
                  f"| {result.get('attacker_ip')} → {result.get('target_endpoint')}")
        else:
            print(f"✅ Normal: {log_line[:80]}")

        return jsonify(result)

    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "ok",
        "ai_backend": MODEL,
        "es_connected": es.ping()
    })

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=5000, debug=False)
