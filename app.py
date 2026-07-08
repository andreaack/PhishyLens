from flask import Flask, request, jsonify, render_template_string, send_from_directory
from datetime import datetime
import os, re, json, sqlite3, hashlib, requests

from analyzers.url_analyzer   import analyze_url
from analyzers.email_analyzer import analyze_email
from analyzers.hash_analyzer  import analyze_hash
from utils.scoring            import build_verdict
from utils.threat_intel       import lookup_ip

app = Flask(__name__, static_folder='static', template_folder='.')

DB_PATH = os.getenv('DB_PATH', '/tmp/cases.db' if os.getenv('VERCEL') else 'cases.db')

# ─── DATABASE ────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS cases (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT    UNIQUE,
                type        TEXT    NOT NULL,
                input       TEXT    NOT NULL,
                score       INTEGER NOT NULL,
                verdict     TEXT    NOT NULL,
                action      TEXT    NOT NULL,
                findings    TEXT    NOT NULL,
                created_at  TEXT    NOT NULL
            )
        ''')
        conn.commit()

def generate_case_number(last_id: int) -> str:
    return f"CASE-{datetime.now().year}-{last_id:05d}"

# ─── ROUTES ──────────────────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory('.', 'dashboard.html')

@app.route('/static/<path:filename>')
def static_files(filename):
    return send_from_directory('static', filename)

@app.route('/assets/<path:filename>')
def assets(filename):
    return send_from_directory('assets', filename)

@app.route('/api/health')
def health():
    return jsonify({'status': 'operational', 'service': 'PhishyLens Threat Intelligence Workbench', 'timestamp': datetime.utcnow().isoformat()})

# ─── ANALYZE ENDPOINTS ───────────────────────────────────────
@app.route('/api/analyze/url', methods=['POST'])
def analyze_url_route():
    data = request.get_json(silent=True) or {}
    url  = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    try:
        result = analyze_url(url)
        _save_case('url', url, result)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze/email', methods=['POST'])
def analyze_email_route():
    data = request.get_json(silent=True) or {}
    raw  = (data.get('raw') or '').strip()
    if not raw:
        return jsonify({'error': 'No email content provided'}), 400
    try:
        result = analyze_email(raw)
        _save_case('email', raw[:200], result)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze/hash', methods=['POST'])
def analyze_hash_route():
    data = request.get_json(silent=True) or {}
    h    = (data.get('hash') or '').strip()
    if not h:
        return jsonify({'error': 'No hash value provided'}), 400
    try:
        result = analyze_hash(h)
        _save_case('hash', h, result)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze/ip', methods=['POST'])
def analyze_ip_route():
    data = request.get_json(silent=True) or {}
    ip   = (data.get('ip') or '').strip()
    if not ip:
        return jsonify({'error': 'No IP address provided'}), 400
    try:
        result = lookup_ip(ip)
        _save_case('ip', ip, result)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── CASE RETRIEVAL ──────────────────────────────────────────
@app.route('/api/case/<case_id>')
def get_case(case_id):
    with get_db() as conn:
        row = conn.execute(
            'SELECT * FROM cases WHERE case_number = ?', (case_id,)
        ).fetchone()
    if not row:
        return jsonify({'error': 'Analysis not found'}), 404
    return jsonify(dict(row))

@app.route('/api/cases/stats')
def case_stats():
    with get_db() as conn:
        rows = conn.execute('SELECT verdict, COUNT(*) as cnt FROM cases GROUP BY verdict').fetchall()
        total = conn.execute('SELECT COUNT(*) as cnt FROM cases').fetchone()['cnt']
        today = conn.execute(
            "SELECT COUNT(*) as cnt FROM cases WHERE DATE(created_at) = DATE('now')"
        ).fetchone()['cnt']
    stats = {r['verdict']: r['cnt'] for r in rows}
    return jsonify({
        'total':      total,
        'malicious':  stats.get('MALICIOUS', 0) + stats.get('GUILTY', 0),
        'suspicious': stats.get('SUSPICIOUS', 0) + stats.get('PERSON OF INTEREST', 0),
        'benign':     stats.get('BENIGN', 0) + stats.get('CLEARED', 0),
        'today':      today,
    })

@app.route('/api/cases/recent')
def recent_cases():
    limit = min(int(request.args.get('limit', 10)), 50)
    with get_db() as conn:
        rows = conn.execute(
            'SELECT case_number, type, input, score, verdict, created_at FROM cases ORDER BY id DESC LIMIT ?',
            (limit,)
        ).fetchall()
    return jsonify({'cases': [dict(r) for r in rows]})

@app.route('/api/cases/search')
def search_cases():
    q       = request.args.get('q', '').strip()
    kind    = request.args.get('type', '').strip()
    verdict = request.args.get('verdict', '').strip()
    limit   = min(int(request.args.get('limit', 20)), 100)

    sql    = 'SELECT case_number, type, input, score, verdict, created_at FROM cases WHERE 1=1'
    params = []
    if q:
        sql    += ' AND input LIKE ?'
        params.append(f'%{q}%')
    if kind:
        sql    += ' AND type = ?'
        params.append(kind)
    if verdict:
        sql    += ' AND (verdict = ? OR verdict = ?)'
        legacy = {'MALICIOUS': 'GUILTY', 'SUSPICIOUS': 'PERSON OF INTEREST', 'BENIGN': 'CLEARED'}.get(verdict, verdict)
        params.extend([verdict, legacy])
    sql += ' ORDER BY id DESC LIMIT ?'
    params.append(limit)

    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return jsonify({'cases': [dict(r) for r in rows]})

# ─── ANALYST TOOLS ───────────────────────────────────────────
@app.route('/api/tools/decode', methods=['POST'])
def tool_decode():
    """Cipher chain decoder: Base64 → Hex → URL → ROT13."""
    import base64, urllib.parse
    data  = request.get_json(silent=True) or {}
    text  = (data.get('text') or '').strip()
    if not text:
        return jsonify({'error': 'No intercepted message provided'}), 400

    results = []

    # Base64
    try:
        decoded = base64.b64decode(text + '==').decode('utf-8', errors='ignore')
        if decoded and decoded.isprintable():
            results.append({'method': 'BASE64', 'result': decoded})
    except Exception:
        pass

    # Hex
    hex_clean = re.sub(r'\s', '', text)
    if re.match(r'^[0-9a-fA-F]+$', hex_clean) and len(hex_clean) % 2 == 0:
        try:
            decoded = bytes.fromhex(hex_clean).decode('utf-8', errors='ignore')
            if decoded.isprintable():
                results.append({'method': 'HEX', 'result': decoded})
        except Exception:
            pass

    # URL decode
    url_decoded = urllib.parse.unquote(text)
    if url_decoded != text:
        results.append({'method': 'URL', 'result': url_decoded})

    # ROT13
    rot13 = text.translate(str.maketrans(
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
        'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'
    ))
    if rot13 != text:
        results.append({'method': 'ROT13', 'result': rot13})

    return jsonify({'results': results or [{'method': 'NONE', 'result': 'No decoding possible'}]})


@app.route('/api/tools/extract', methods=['POST'])
def tool_extract():
    """IOC extractor from raw text blob."""
    data = request.get_json(silent=True) or {}
    text = data.get('text') or ''
    if not text:
        return jsonify({'error': 'No field report text provided'}), 400

    iocs = {
        'urls':    re.findall(r'https?://[^\s<>"\']+', text),
        'ips':     re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text),
        'emails':  re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-z]{2,}', text),
        'hashes':  re.findall(r'\b[a-fA-F0-9]{32,64}\b', text),
        'domains': re.findall(r'(?<![/@])\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b', text),
    }
    return jsonify({'iocs': iocs})


@app.route('/api/tools/flagscan', methods=['POST'])
def tool_flagscan():
    """CTF flag pattern finder."""
    data  = request.get_json(silent=True) or {}
    text  = data.get('text') or ''
    if not text:
        return jsonify({'error': 'No text to search'}), 400

    patterns = [
        r'[A-Z]{2,8}\{[^}]+\}',
        r'flag\{[^}]+\}',
        r'CTF\{[^}]+\}',
        r'picoCTF\{[^}]+\}',
        r'HTB\{[^}]+\}',
        r'THM\{[^}]+\}',
        r'[A-Z]{2,8}_CTF\{[^}]+\}',
    ]
    found = []
    for p in patterns:
        found.extend(re.findall(p, text, re.IGNORECASE))

    unique = list(dict.fromkeys(found))
    return jsonify({'flags': unique, 'count': len(unique)})


@app.route('/api/tools/hashcrack', methods=['POST'])
def tool_hashcrack():
    """Hash reversal via public APIs."""
    data     = request.get_json(silent=True) or {}
    hash_val = (data.get('hash') or '').strip().lower()
    if not hash_val:
        return jsonify({'error': 'No hash submitted'}), 400

    # Detect hash type
    hash_type = 'unknown'
    if re.match(r'^[a-f0-9]{32}$', hash_val):
        hash_type = 'MD5'
    elif re.match(r'^[a-f0-9]{40}$', hash_val):
        hash_type = 'SHA1'
    elif re.match(r'^[a-f0-9]{64}$', hash_val):
        hash_type = 'SHA256'

    # Try md5hashing.net
    plaintext = None
    try:
        r = requests.get(
            f'https://md5hashing.net/api/hash/search/{hash_val}',
            timeout=3, headers={'Accept': 'application/json'}
        )
        if r.ok:
            j = r.json()
            if j.get('found'):
                plaintext = j.get('plaintext')
    except Exception:
        pass

    return jsonify({
        'hash':      hash_val,
        'hash_type': hash_type,
        'found':     plaintext is not None,
        'plaintext': plaintext,
    })

# ─── HELPERS ─────────────────────────────────────────────────
def _save_case(kind: str, input_val: str, result: dict):
    with get_db() as conn:
        cursor = conn.execute('''
            INSERT INTO cases
              (case_number, type, input, score, verdict, action, findings, created_at)
            VALUES (?,?,?,?,?,?,?,?)
        ''', (
            '',  
            kind,
            input_val,
            result.get('score', result.get('risk_score', 0)),
            result.get('verdict', result.get('classification', 'CLEARED')),
            result.get('suggested_action', 'SAFE'),
            json.dumps(result.get('findings', [])),
            datetime.utcnow().isoformat()
        ))
        case_num = generate_case_number(cursor.lastrowid)
        conn.execute('UPDATE cases SET case_number=? WHERE id=?', (case_num, cursor.lastrowid))
        conn.commit()
    result['case_number'] = case_num
    
@app.route('/api/ai/analyze', methods=['POST'])
def ai_analyze():
    from utils.ai_analysis import get_ai_analysis
    data     = request.get_json(silent=True) or {}
    mode     = data.get('mode', '')
    input_val= data.get('input', '')
    findings = data.get('findings', [])
    verdict  = data.get('verdict', '')
    score    = data.get('score', 0)

    if not input_val:
        return jsonify({'error': 'No input provided'}), 400

    analysis = get_ai_analysis(mode, input_val, findings, verdict, score)
    if not analysis:
        return jsonify({'error': 'AI unavailable — check OPENROUTER_API_KEY in .env'}), 503

    return jsonify({'analysis': analysis})

# ─── MAIN ────────────────────────────────────────────────────
# init_db() must run on import too, not just when run directly —
# Vercel (and other serverless platforms) import `app` without
# ever executing the __main__ block below.
init_db()

if __name__ == '__main__':
    port  = int(os.getenv('PORT', 5000))
    debug = os.getenv('FLASK_DEBUG', '0') == '1'
    print(f"[PhishyLens] Threat Intelligence Workbench — http://localhost:{port}")
    app.run(debug=debug, host='0.0.0.0', port=port)
