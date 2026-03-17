"""
CLIF SecureBank — Demo Vulnerable Web Application
==================================================
A realistic banking portal that generates structured JSON logs
and sends them to Vector (TCP NDJSON on port 9514) for the
full CLIF pipeline to ingest, triage, investigate, and verify.

Every HTTP request, auth event, and suspicious action produces
logs that Vector's mega_transform classifies into security,
network, or raw events — triggering the AI agent pipeline.
"""

import json
import socket
import time
import uuid
import random
import hashlib
import os
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, abort
)

# =============================================================================
# Configuration
# =============================================================================

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "clif-demo-secret-key-change-me")

VECTOR_HOST = os.environ.get("VECTOR_HOST", "localhost")
VECTOR_PORT = int(os.environ.get("VECTOR_PORT", "9514"))
BANK_HOSTNAME = os.environ.get("BANK_HOSTNAME", "securebank-web01")

# Simulated user database
USERS_DB = {
    "admin": {
        "password": hashlib.sha256("Admin@2026!".encode()).hexdigest(),
        "role": "admin",
        "full_name": "Sarah Chen",
        "email": "s.chen@securebank.com",
    },
    "john.doe": {
        "password": hashlib.sha256("Welcome123".encode()).hexdigest(),
        "role": "user",
        "full_name": "John Doe",
        "email": "j.doe@securebank.com",
    },
    "jane.smith": {
        "password": hashlib.sha256("Password1!".encode()).hexdigest(),
        "role": "user",
        "full_name": "Jane Smith",
        "email": "j.smith@securebank.com",
    },
    "mike.ops": {
        "password": hashlib.sha256("Ops$ecure99".encode()).hexdigest(),
        "role": "operator",
        "full_name": "Mike Operations",
        "email": "m.ops@securebank.com",
    },
}

# Simulated transaction data
TRANSACTIONS = [
    {"id": "TXN-001", "from": "john.doe", "to": "EXT-9981", "amount": 1250.00, "currency": "USD", "status": "completed", "date": "2026-03-15"},
    {"id": "TXN-002", "from": "john.doe", "to": "EXT-4422", "amount": 89.99, "currency": "USD", "status": "completed", "date": "2026-03-14"},
    {"id": "TXN-003", "from": "jane.smith", "to": "EXT-1100", "amount": 5400.00, "currency": "USD", "status": "pending", "date": "2026-03-15"},
    {"id": "TXN-004", "from": "admin", "to": "PAYROLL", "amount": 125000.00, "currency": "USD", "status": "completed", "date": "2026-03-13"},
    {"id": "TXN-005", "from": "mike.ops", "to": "VENDOR-77", "amount": 33200.00, "currency": "USD", "status": "completed", "date": "2026-03-12"},
]

# Simulated customer PII (exfiltration target)
CUSTOMERS = [
    {"id": f"CUST-{i:04d}", "name": f"Customer {i}", "ssn": f"***-**-{random.randint(1000,9999)}", "balance": round(random.uniform(1000, 500000), 2)}
    for i in range(1, 201)
]

# Track failed login attempts per IP
_failed_logins = {}


# =============================================================================
# Logging to Vector (TCP NDJSON on port 9514)
# =============================================================================

def send_log(log_dict):
    """Send a JSON log line to Vector's tcp_json source via TCP."""
    log_dict.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    log_dict.setdefault("hostname", BANK_HOSTNAME)
    log_dict.setdefault("source", "securebank")
    log_dict.setdefault("request_id", str(uuid.uuid4())[:8])

    line = json.dumps(log_dict, default=str) + "\n"
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((VECTOR_HOST, VECTOR_PORT))
        sock.sendall(line.encode("utf-8"))
        sock.close()
    except Exception as e:
        # Silently fail in demo — print for debugging
        print(f"[LOG-SEND-FAIL] {e} | {line[:120]}")


def log_security(category, severity, message, **extra):
    """Emit a security-classified log event."""
    send_log({
        "clif_event_type": "security",
        "level": ["INFO", "INFO", "WARNING", "ERROR", "CRITICAL"][min(severity, 4)],
        "category": category,
        "severity": severity,
        "description": message,
        "message": message,
        "user_id": extra.get("user_id", session.get("user", "")),
        "ip_address": extra.get("ip", request.remote_addr if request else "0.0.0.0"),
        "mitre_tactic": extra.get("mitre_tactic", ""),
        "mitre_technique": extra.get("mitre_technique", ""),
        **{k: v for k, v in extra.items() if k not in ("user_id", "ip", "mitre_tactic", "mitre_technique")},
    })


def log_network(src_ip, dst_ip, dst_port, protocol="TCP", bytes_sent=0, bytes_received=0, **extra):
    """Emit a network event log."""
    send_log({
        "clif_event_type": "network",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": random.randint(40000, 65000),
        "dst_port": dst_port,
        "protocol": protocol,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "direction": "inbound",
        "duration_ms": random.randint(1, 500),
        "message": extra.get("message", f"Connection {src_ip} -> {dst_ip}:{dst_port}"),
        "level": "INFO",
        **{k: v for k, v in extra.items() if k != "message"},
    })


def log_access(message, level="INFO"):
    """Emit a generic access/raw log."""
    send_log({
        "level": level,
        "message": message,
        "user_id": session.get("user", "anonymous"),
        "ip_address": request.remote_addr if request else "0.0.0.0",
    })


# =============================================================================
# Auth decorator
# =============================================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            log_security(
                "privilege-escalation", 3,
                f"Access denied: user '{session['user']}' attempted to access admin panel — privilege escalation attempt",
                user_id=session["user"],
                ip=request.remote_addr,
                mitre_tactic="privilege-escalation",
                mitre_technique="T1548",
            )
            abort(403)
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# Routes
# =============================================================================

@app.route("/")
def index():
    log_access(f"Homepage accessed from {request.remote_addr}")
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        ip = request.remote_addr
        pw_hash = hashlib.sha256(password.encode()).hexdigest()

        # Log network event for the connection
        log_network(ip, "10.0.1.50", 443, bytes_sent=len(password) + len(username), bytes_received=256)

        user = USERS_DB.get(username)
        if user and user["password"] == pw_hash:
            # ── Successful login ──
            session["user"] = username
            session["role"] = user["role"]
            session["login_time"] = datetime.now(timezone.utc).isoformat()

            # Check if this IP had many failed attempts before success (suspicious!)
            fails = _failed_logins.get(ip, 0)
            if fails >= 5:
                log_security(
                    "auth", 4,
                    f"Login successful AFTER {fails} failed attempts — possible brute force success. "
                    f"user={username} ip={ip} — authentication failure pattern followed by access",
                    user_id=username, ip=ip,
                    mitre_tactic="credential-access",
                    mitre_technique="T1110",
                )
            else:
                log_security(
                    "auth", 1,
                    f"Login successful for user={username} from ip={ip} — session opened",
                    user_id=username, ip=ip,
                    mitre_tactic="initial-access",
                    mitre_technique="T1078",
                )
            _failed_logins[ip] = 0
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(url_for("dashboard"))
        else:
            # ── Failed login ──
            _failed_logins[ip] = _failed_logins.get(ip, 0) + 1
            count = _failed_logins[ip]

            if count >= 10:
                log_security(
                    "auth", 4,
                    f"Brute force detected: {count} failed login attempts from ip={ip} "
                    f"for user='{username}' — account locked threshold exceeded — brute force attack",
                    user_id=username, ip=ip,
                    mitre_tactic="credential-access",
                    mitre_technique="T1110",
                )
            elif count >= 5:
                log_security(
                    "auth", 3,
                    f"Multiple authentication failures: {count} failed password attempts from ip={ip} "
                    f"for user='{username}' — possible credential stuffing — login failed",
                    user_id=username, ip=ip,
                    mitre_tactic="credential-access",
                    mitre_technique="T1110",
                )
            else:
                log_security(
                    "auth", 2,
                    f"Authentication failure: invalid user or password for user='{username}' "
                    f"from ip={ip} — failed password — login failed",
                    user_id=username, ip=ip,
                    mitre_tactic="credential-access",
                    mitre_technique="T1078",
                )
            flash("Invalid username or password.", "danger")
            return render_template("login.html", error=True)

    return render_template("login.html")


@app.route("/logout")
def logout():
    user = session.get("user", "unknown")
    log_access(f"User {user} logged out from {request.remote_addr}")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = session["user"]
    log_access(f"Dashboard accessed by user={user}")
    user_txns = [t for t in TRANSACTIONS if t["from"] == user or session.get("role") == "admin"]
    return render_template("dashboard.html", user=USERS_DB[user], transactions=user_txns)


@app.route("/admin")
@admin_required
def admin_panel():
    log_security(
        "auth", 2,
        f"Admin panel accessed by user={session['user']} from ip={request.remote_addr} — "
        f"is_admin_action=true",
        user_id=session["user"],
        ip=request.remote_addr,
    )
    return render_template("admin.html", users=USERS_DB, transactions=TRANSACTIONS)


# =============================================================================
# API Endpoints (attack targets)
# =============================================================================

@app.route("/api/users", methods=["GET"])
@login_required
def api_users():
    """User listing API — exfiltration target."""
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)

    # Detect bulk download (exfiltration signal)
    if per_page > 50:
        log_security(
            "exfiltration", 4,
            f"Exfiltration attempt: user={session['user']} requested {per_page} customer records "
            f"in single API call — data leak — unusual transfer — large upload from ip={request.remote_addr}",
            user_id=session["user"],
            ip=request.remote_addr,
            mitre_tactic="exfiltration",
            mitre_technique="T1041",
        )
    else:
        log_access(f"API /api/users accessed by {session['user']} page={page} per_page={per_page}")

    start = (page - 1) * per_page
    end = start + per_page
    return jsonify({
        "users": CUSTOMERS[start:end],
        "total": len(CUSTOMERS),
        "page": page,
        "per_page": per_page,
    })


@app.route("/api/transactions", methods=["GET"])
@login_required
def api_transactions():
    """Transaction API."""
    log_access(f"API /api/transactions accessed by {session['user']}")
    if session.get("role") == "admin":
        return jsonify({"transactions": TRANSACTIONS})
    user_txns = [t for t in TRANSACTIONS if t["from"] == session["user"]]
    return jsonify({"transactions": user_txns})


@app.route("/api/export", methods=["GET"])
@login_required
def api_export():
    """Bulk data export — major exfiltration target."""
    fmt = request.args.get("format", "json")

    # This is always suspicious — bulk export
    log_security(
        "exfiltration", 4,
        f"Bulk data export triggered by user={session['user']} format={fmt} — "
        f"exfiltration of {len(CUSTOMERS)} customer records — data leak — "
        f"unusual transfer — large upload — {len(CUSTOMERS) * 200} bytes from ip={request.remote_addr}",
        user_id=session["user"],
        ip=request.remote_addr,
        mitre_tactic="exfiltration",
        mitre_technique="T1041",
    )

    # Also emit network event for the large data transfer
    log_network(
        "10.0.1.50", request.remote_addr, 443,
        bytes_sent=len(CUSTOMERS) * 200,
        bytes_received=64,
        message=f"Large outbound data transfer: {len(CUSTOMERS) * 200} bytes to {request.remote_addr} — unusual transfer",
    )

    return jsonify({"customers": CUSTOMERS, "exported_by": session["user"], "count": len(CUSTOMERS)})


@app.route("/api/search", methods=["GET"])
@login_required
def api_search():
    """Search endpoint — SQL injection target."""
    query = request.args.get("q", "")

    # Detect SQL injection patterns
    sqli_patterns = ["'", '"', "--", ";", "UNION", "SELECT", "DROP", "INSERT", "DELETE", "OR 1=1", "' OR '", "1=1"]
    is_sqli = any(p.lower() in query.lower() for p in sqli_patterns)

    if is_sqli:
        log_security(
            "injection", 4,
            f"SQL injection attempt detected: user={session['user']} query=\"{query}\" — "
            f"access denied — malicious input — from ip={request.remote_addr}",
            user_id=session["user"],
            ip=request.remote_addr,
            mitre_tactic="initial-access",
            mitre_technique="T1190",
        )
        return jsonify({"error": "Invalid search query"}), 400

    log_access(f"Search query by {session['user']}: q={query}")
    results = [c for c in CUSTOMERS if query.lower() in c["name"].lower()] if query else []
    return jsonify({"results": results[:20], "query": query})


@app.route("/api/transfer", methods=["POST"])
@login_required
def api_transfer():
    """Fund transfer — for demonstrating suspicious transaction patterns."""
    data = request.get_json(silent=True) or {}
    amount = data.get("amount", 0)
    to_account = data.get("to", "unknown")

    if amount > 50000:
        log_security(
            "exfiltration", 4,
            f"Suspicious high-value transfer: user={session['user']} amount=${amount:,.2f} "
            f"to={to_account} — unusual transfer — possible money laundering from ip={request.remote_addr}",
            user_id=session["user"],
            ip=request.remote_addr,
            mitre_tactic="exfiltration",
            mitre_technique="T1041",
        )
    else:
        log_access(f"Transfer: user={session['user']} amount=${amount:,.2f} to={to_account}")

    return jsonify({"status": "processed", "transaction_id": f"TXN-{uuid.uuid4().hex[:6].upper()}"})


# =============================================================================
# Error handlers
# =============================================================================

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Access Denied — Insufficient Privileges"), 403

@app.errorhandler(404)
def not_found(e):
    log_security(
        "discovery", 2,
        f"404 Not Found: {request.path} from ip={request.remote_addr} — "
        f"possible directory enumeration — port scan",
        ip=request.remote_addr,
        mitre_tactic="discovery",
        mitre_technique="T1046",
    )
    return render_template("error.html", code=404, message="Page Not Found"), 404


# =============================================================================
# Health check (for Docker)
# =============================================================================

@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "securebank", "version": "1.0.0"})


# =============================================================================
# Main
# =============================================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f"[SecureBank] Starting on port {port}")
    print(f"[SecureBank] Vector endpoint: {VECTOR_HOST}:{VECTOR_PORT}")
    app.run(host="0.0.0.0", port=port, debug=True)
