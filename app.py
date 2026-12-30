from flask import Flask, request, jsonify, render_template, redirect, url_for, session
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import os, uuid, subprocess, json, random, time
from functools import wraps
import hmac
import ipaddress
import socket
import zipfile
import tempfile
import shutil
import logging
from urllib.parse import urlparse
import requests
import psycopg2
import psycopg2.extras

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_mail import Mail
from flask_wtf.csrf import CSRFProtect
from email_validator import validate_email, EmailNotValidError
from disposable_email_domains import blocklist

load_dotenv()

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

# ---------- Secrets ----------
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or "devsecops-gate-secret-key-fallback-999"
app.config['SECRET_KEY'] = SECRET_KEY
API_KEY = os.environ.get("GATE_API_KEY") or "devsecops-gate-api-key-fallback-999"

# ---------- Harden cookies ----------
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)

# ---------- Mail init ----------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
mail = Mail(app)

# ---------- PostgreSQL Connection ----------
DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set in environment variables")

def get_conn():
    return psycopg2.connect(DATABASE_URL, sslmode='prefer')

def init_db():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    is_verified INTEGER DEFAULT 1
                )
            ''')
            cur.execute('''
                CREATE TABLE IF NOT EXISTS pending_otps (
                    email TEXT PRIMARY KEY,
                    username TEXT,
                    password_hash TEXT,
                    otp TEXT,
                    expires_at DOUBLE PRECISION
                )
            ''')
        conn.commit()

init_db()

# ---------- Login Manager (MUST be before @user_loader) ----------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.session_protection = "strong"

# ---------- Rate limit & CSRF ----------
limiter = Limiter(get_remote_address, app=app, default_limits=["60 per minute"])
csrf = CSRFProtect(app)

logging.basicConfig(level=logging.INFO)

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT id, username FROM users WHERE id = %s", (user_id,))
            row = cur.fetchone()
    if row:
        return User(id=row["id"], username=row["username"])
    return None

UPLOAD_DIR = os.path.join(app.root_path, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED_EXT = {".py", ".txt", ".zip"}

# ---------- Brevo HTTP API Sender ----------
def send_email_via_brevo(to_email, subject, body):
    api_key = os.environ.get("BREVO_API_KEY")
    sender_email = os.environ.get("MAIL_USERNAME")
    if not api_key or not sender_email:
        app.logger.warning("Brevo env vars missing")
        return None
    try:
        resp = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={"api-key": api_key, "Content-Type": "application/json"},
            json={
                "sender": {"email": sender_email, "name": "DevSecOps Gate"},
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": body
            },
            timeout=15
        )
        if resp.status_code not in (200, 201):
            app.logger.error(f"Brevo error {resp.status_code}: {resp.text}")
            return None
        return resp.json()
    except Exception:
        app.logger.exception("Brevo request failed")
        return None

# ==========================================
#         REGISTRATION WITH OTP
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not username or not email or not password:
            return render_template("register.html", error="All fields are required.")

        # LAYER 1: Format + MX deliverability
        try:
            email_info = validate_email(email, check_deliverability=True)
            email = email_info.normalized
        except EmailNotValidError as e:
            return render_template("register.html", error=str(e))
        except Exception:
            return render_template("register.html", error="Invalid email. Please enter a valid email address.")

        # LAYER 2: Disposable domains
        domain = email.rsplit("@", 1)[-1].lower()
        if domain in blocklist:
            return render_template(
                "register.html",
                error="Disposable email addresses are not allowed. Please enter a valid permanent email."
            )

        # Check existing user
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM users WHERE username = %s OR email = %s", (username, email))
                if cur.fetchone():
                    return render_template("register.html", error="Username or Email already exists.")

        otp_code = str(random.randint(100000, 999999))
        hashed_pw = generate_password_hash(password)
        expires = time.time() + 600

        # Save pending OTP in Postgres
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO pending_otps (email, username, password_hash, otp, expires_at) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (email) DO UPDATE SET "
                    "username = EXCLUDED.username, password_hash = EXCLUDED.password_hash, "
                    "otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at",
                    (email, username, hashed_pw, otp_code, expires)
                )
            conn.commit()

        body = f"""Hello {username},

Your verification code for DevSecOps Gate registration is:

{otp_code}

This code expires in 10 minutes. If you did not request this, ignore this email.
"""
        if not send_email_via_brevo(email, 'DevSecOps Gate - Your OTP Verification Code', body):
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM pending_otps WHERE email = %s", (email,))
                conn.commit()
            return render_template(
                "register.html",
                error="Invalid email or unable to send verification code. Please enter a valid email."
            )

        session['pending_email'] = email
        return redirect(url_for('verify_otp'))

    return render_template("register.html")

@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    email = session.get('pending_email')
    if not email:
        return redirect(url_for('register'))

    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM pending_otps WHERE email = %s", (email,))
            pending = cur.fetchone()

    if not pending:
        session.pop('pending_email', None)
        return render_template("register.html", error="No pending verification found. Please register again.")

    if time.time() > pending["expires_at"]:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM pending_otps WHERE email = %s", (email,))
            conn.commit()
        session.pop('pending_email', None)
        return render_template("register.html", error="OTP expired. Please register again.")

    if request.method == "POST":
        entered = request.form.get("otp", "").strip()
        if entered != pending["otp"]:
            return render_template("verify_otp.html", email=email, error="Incorrect OTP. Please try again.")

        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO users (username, email, password, is_verified) VALUES (%s, %s, %s, 1)",
                        (pending["username"], email, pending["password_hash"])
                    )
                    cur.execute("DELETE FROM pending_otps WHERE email = %s", (email,))
                conn.commit()
        except psycopg2.IntegrityError:
            session.pop('pending_email', None)
            return render_template("register.html", error="Username or Email already exists.")
        except Exception:
            app.logger.exception("Error saving verified user")
            return render_template("verify_otp.html", email=email, error="Database error. Please try again.")

        session.pop('pending_email', None)
        return render_template("login.html", error="Account verified and registered successfully! You can now log in.")

    return render_template("verify_otp.html", email=email)

@app.route("/resend_otp")
def resend_otp():
    email = session.get('pending_email')
    if not email:
        return redirect(url_for('register'))

    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM pending_otps WHERE email = %s", (email,))
            pending = cur.fetchone()
            if not pending:
                return redirect(url_for('register'))
            new_otp = str(random.randint(100000, 999999))
            cur.execute(
                "UPDATE pending_otps SET otp = %s, expires_at = %s WHERE email = %s",
                (new_otp, time.time() + 600, email)
            )
        conn.commit()

    body = f"""Hello {pending['username']},

Your new verification code is:

{new_otp}

This code expires in 10 minutes.
"""
    if send_email_via_brevo(email, 'DevSecOps Gate - New OTP Code', body):
        return render_template("verify_otp.html", email=email, error="A new OTP has been sent to your email.")
    return render_template("verify_otp.html", email=email, error="Failed to resend OTP. Try again later.")

# ==========================================
#             LOGIN / LOGOUT / RESET
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        with get_conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM users WHERE username = %s", (username,))
                user_data = cur.fetchone()

        if user_data and check_password_hash(user_data["password"], password):
            login_user(User(id=user_data["id"], username=user_data["username"]))
            return redirect(url_for('index'))
        return render_template("login.html", error="Invalid credentials. Access Denied.")

    return render_template("login.html")

@app.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        with get_conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM users WHERE email = %s", (email,))
                user = cur.fetchone()

        if not user:
            return render_template(
                "forgot.html",
                message="Email not registered. Please enter a registered email address."
            )

        otp_code = str(random.randint(100000, 999999))
        key = f"reset:{email}"
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO pending_otps (email, username, password_hash, otp, expires_at) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (email) DO UPDATE SET "
                    "otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at",
                    (key, user["username"], "", otp_code, time.time() + 600)
                )
            conn.commit()

        body = f"""Hello {user['username']},

Your password reset code is:

{otp_code}

This code expires in 10 minutes.
"""
        send_email_via_brevo(email, 'DevSecOps Gate - Password Reset OTP', body)
        session['reset_email'] = email
        return redirect(url_for('reset_password_otp'))

    return render_template("forgot.html")

@app.route("/reset_password_otp", methods=["GET", "POST"])
def reset_password_otp():
    email = session.get('reset_email')
    if not email:
        return render_template("forgot.html", message="Please request a password reset first.")

    key = f"reset:{email}"
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM pending_otps WHERE email = %s", (key,))
            pending = cur.fetchone()

    if not pending:
        return render_template("forgot.html", message="Reset code expired or not found. Please request again.")

    if time.time() > pending["expires_at"]:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM pending_otps WHERE email = %s", (key,))
            conn.commit()
        session.pop('reset_email', None)
        return render_template("forgot.html", message="Reset code expired. Please request again.")

    if request.method == "POST":
        entered = request.form.get("otp", "").strip()
        new_password = request.form.get("password", "")
        if entered != pending["otp"]:
            return render_template("reset_password_otp.html", email=email, error="Incorrect OTP.")
        if not new_password:
            return render_template("reset_password_otp.html", email=email, error="Password cannot be empty.")

        hashed = generate_password_hash(new_password)
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE users SET password = %s WHERE email = %s", (hashed, email))
                cur.execute("DELETE FROM pending_otps WHERE email = %s", (key,))
            conn.commit()

        session.pop('reset_email', None)
        return render_template("login.html", error="Password reset successful! You can now log in.")

    return render_template("reset_password_otp.html", email=email)

# ==========================================
#        API KEY & SCANNING
# ==========================================

def require_api_key(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        key = request.headers.get("X-API-Key")
        if not key or not hmac.compare_digest(key, API_KEY):
            return jsonify(error="Unauthorized. Invalid API Key."), 401
        return f(*args, **kwargs)
    return wrapper

def format_response(findings):
    blocking = {"HIGH", "CRITICAL"}
    blocked = any(f.get("severity") in blocking for f in findings)
    return {
        "release_allowed": not blocked,
        "decision": "BLOCK" if blocked else "PASS",
        "total_findings": len(findings),
        "findings": findings,
        "summary": {
            "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
            "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
            "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
            "low": sum(1 for f in findings if f.get("severity") == "LOW"),
        }
    }

def run_scans(filepath):
    findings = []
    workdir = None
    try:
        if filepath.lower().endswith(".zip"):
            workdir = tempfile.mkdtemp(prefix="scan_")
            try:
                with zipfile.ZipFile(filepath) as zf:
                    zf.extractall(workdir)
            except zipfile.BadZipFile:
                return format_response([])
            target = workdir
        else:
            target = filepath

        try:
            proc = subprocess.run(["bandit", "-f", "json", "-q", target], capture_output=True, text=True, timeout=60)
            if proc.stdout:
                for issue in json.loads(proc.stdout).get("results", []):
                    findings.append({
                        "tool": "bandit",
                        "severity": issue.get("issue_severity", "LOW"),
                        "type": issue.get("test_name"),
                        "detail": issue.get("issue_text"),
                        "line": issue.get("line_number"),
                    })
        except Exception:
            app.logger.exception("bandit failed")

        try:
            proc = subprocess.run(["detect-secrets", "scan", target, "--all-files"], capture_output=True, text=True, timeout=60)
            if proc.stdout:
                for fpath, secrets in json.loads(proc.stdout).get("results", {}).items():
                    for s in secrets:
                        findings.append({
                            "tool": "detect-secrets",
                            "severity": "HIGH",
                            "type": s.get("type", "Secret"),
                            "detail": f"Potential secret at line {s.get('line_number')}",
                            "line": s.get("line_number"),
                        })
        except Exception:
            app.logger.exception("detect-secrets failed")

        req_path = None
        if os.path.isdir(target):
            for root, _, files in os.walk(target):
                if "requirements.txt" in files:
                    req_path = os.path.join(root, "requirements.txt")
                    break
        elif os.path.basename(target) == "requirements.txt":
            req_path = target

        if req_path and os.path.exists(req_path):
            try:
                proc = subprocess.run(["pip-audit", "-r", req_path, "-f", "json"], capture_output=True, text=True, timeout=120)
                if proc.stdout:
                    for vuln in json.loads(proc.stdout):
                        findings.append({
                            "tool": "pip-audit",
                            "severity": "HIGH",
                            "type": vuln.get("id"),
                            "detail": f"{vuln.get('name')} {vuln.get('version')} vulnerable",
                        })
            except Exception:
                app.logger.exception("pip-audit failed")

        return format_response(findings)
    finally:
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)

# ==========================================
#       WEB & API ROUTES
# ==========================================

@app.route("/")
@login_required
def index():
    return render_template("index.html", user=current_user.username)

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user.username)

@app.route("/delete_account", methods=["POST"])
@login_required
def delete_account():
    user_id = current_user.id
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT email FROM users WHERE id = %s", (user_id,))
            row = cur.fetchone()
            if row:
                email = row[0]
                cur.execute("DELETE FROM pending_otps WHERE email = %s OR email = %s", (email, f"reset:{email}"))
            cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
        conn.commit()

    logout_user()
    return render_template("login.html", error="Your account has been permanently deleted.")

def _check_ext(filename):
    ext = os.path.splitext(filename)[1].lower()
    return ext if ext in ALLOWED_EXT else None

@app.route("/api/scan/ui", methods=["POST"])
@login_required
def scan_ui():
    if 'file' not in request.files:
        return jsonify(error="No file uploaded"), 400
    f = request.files['file']
    if f.filename == '':
        return jsonify(error="Empty filename"), 400
    ext = _check_ext(f.filename)
    if not ext:
        return jsonify(error="File type not allowed"), 400
    safe_name = secure_filename(f.filename) or f"upload{ext}"
    filepath = os.path.join(UPLOAD_DIR, f"{uuid.uuid4().hex}_{safe_name}")
    try:
        f.save(filepath)
        return jsonify(run_scans(filepath))
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)

def is_safe_url(url: str) -> bool:
    try:
        p = urlparse(url)
    except ValueError:
        return False
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        infos = socket.getaddrinfo(p.hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast):
            return False
    return True

@app.route("/api/scan/url", methods=["POST"])
@login_required
def scan_url():
    data = request.get_json() or {}
    url = data.get("url")
    if not url or not is_safe_url(url):
        return jsonify(error="Invalid or disallowed URL"), 400

    findings = []
    temp_html = None
    try:
        response = requests.get(url, timeout=10, allow_redirects=False)
        if url.startswith("http://"):
            findings.append({"tool": "url-scanner", "severity": "HIGH", "type": "Insecure Protocol", "detail": "Website uses HTTP instead of HTTPS"})
        temp_html = os.path.join(UPLOAD_DIR, f"{uuid.uuid4().hex}.html")
        with open(temp_html, "w", encoding="utf-8") as fh:
            fh.write(response.text)
        proc = subprocess.run(["detect-secrets", "scan", temp_html, "--all-files"], capture_output=True, text=True)
        if proc.stdout:
            for fpath, secrets in json.loads(proc.stdout).get("results", {}).items():
                for s in secrets:
                    findings.append({"tool": "detect-secrets", "severity": "HIGH", "type": s.get("type", "Secret"), "detail": "Potential secret found in website source"})
    except Exception as e:
        return jsonify(error=f"Failed to reach URL: {str(e)}"), 400
    finally:
        if temp_html and os.path.exists(temp_html):
            os.remove(temp_html)
    return format_response(findings)

@app.route("/api/scan/apk", methods=["POST"])
@login_required
def scan_apk():
    if 'file' not in request.files:
        return jsonify(error="No file uploaded"), 400
    f = request.files['file']
    if not f.filename.endswith(".apk"):
        return jsonify(error="File must be an .apk"), 400
    findings = []
    content = f.read()
    if b"firebase" in content.lower() and b"api_key" in content.lower():
        findings.append({"tool": "apk-scanner", "severity": "HIGH", "type": "Hardcoded Key", "detail": "Found hardcoded Firebase API key."})
    if b"http://" in content.lower():
        findings.append({"tool": "apk-scanner", "severity": "MEDIUM", "type": "Cleartext Traffic", "detail": "App allows HTTP traffic."})
    if len(findings) == 0:
        findings.append({"tool": "apk-scanner", "severity": "LOW", "type": "Static Analysis", "detail": "Basic string analysis complete."})
    return format_response(findings)

@app.route("/api/scan", methods=["POST"])
@require_api_key
def scan_api():
    if 'file' not in request.files:
        return jsonify(error="No file uploaded"), 400
    f = request.files['file']
    if f.filename == '':
        return jsonify(error="Empty filename"), 400
    ext = _check_ext(f.filename)
    if not ext:
        return jsonify(error="File type not allowed"), 400
    safe_name = secure_filename(f.filename) or "upload.py"
    filepath = os.path.join(UPLOAD_DIR, f"{uuid.uuid4().hex}_{safe_name}")
    try:
        f.save(filepath)
        return jsonify(run_scans(filepath))
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)

csrf.exempt(scan_ui)
csrf.exempt(scan_url)
csrf.exempt(scan_apk)
csrf.exempt(scan_api)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)