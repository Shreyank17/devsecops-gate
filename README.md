# 🛡️ DevSecOps Gate

**DevSecOps Gate** is a Flask-based automated security scanner and release gate. Users register with a verified email address, log in securely, scan source code, ZIP archives, URLs, or Android APKs for vulnerabilities and hardcoded secrets, and receive an automated **PASS / BLOCK** release decision.

---

## ✨ Features

- **Multi-layer Email Validation & OTP Verification**
  - Email format + DNS MX deliverability validation (`email-validator`)
  - Disposable / temporary email domain blocking (`disposable-email-domains`)
  - 6-digit OTP sent via **Brevo HTTP API**
  - Account is saved in PostgreSQL **only after the correct OTP is entered**
- **Authentication & Account Management**
  - Register, login, logout, forgot password with OTP reset
  - Dashboard showing logged-in user, scanner link, logout, and delete account
  - Passwords hashed with `werkzeug.security`
- **Automated Security Scanning**
  - **Files (`.py`, `.txt`, `.zip`)**: runs `bandit`, `detect-secrets`, and `pip-audit`
  - **URLs**: checks HTTP vs HTTPS and scans page source for leaked secrets
  - **APKs**: static checks for hardcoded Firebase API keys and cleartext HTTP
  - Returns findings, severity summary, and **PASS / BLOCK** decision
- **CI/CD API Endpoint**
  - `POST /api/scan` authenticated with `X-API-Key` header (constant-time comparison)
- **Security Hardening**
  - CSRF protection on all HTML forms
  - SSRF protection on URL scanner (blocks private / loopback / link-local / reserved IPs)
  - Safe file upload handling (`secure_filename` + UUID prefix + cleanup)
  - Rate limiting via Flask-Limiter
  - Hardened session cookies (`HttpOnly`, `SameSite=Lax`, `Secure` in production)
- **Persistent Database**
  - PostgreSQL on Render (users and pending OTPs persist across restarts/spin-downs)

---

## 🏗️ Tech Stack

- **Backend**: Python, Flask, Flask-Login, Flask-Mail, Flask-WTF, Flask-Limiter
- **Database**: PostgreSQL (`psycopg2`)
- **Email**: Brevo Transactional Email HTTP API
- **Security Tools**: Bandit, detect-secrets, pip-audit
- **Frontend**: HTML, CSS, JavaScript (terminal-themed UI)
- **Deployment**: Render

---

## 🚀 Local Setup

```bash
git clone https://github.com/Shreyank17/devsecops-gate.git
cd devsecops-gate
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS / Linux
pip install -r requirements.txt
