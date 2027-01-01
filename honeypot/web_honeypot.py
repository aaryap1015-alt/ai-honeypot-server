import json
import os
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "0.0.0.0"
PORT = 8080
LOG_FILE = "logs/web_events.jsonl"

LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head><title>Prod Server Admin Login</title></head>
<body style="font-family:Arial;background:#111827;color:#e5e7eb;display:flex;justify-content:center;align-items:center;height:100vh;margin:0">
<div style="background:#1f2937;padding:32px;border-radius:12px;width:320px">
<h2>Server Admin</h2>
<p style="color:#9ca3af">Authorised access only</p>
<p style="color:#f87171">MESSAGE</p>
<form method="POST" action="/login">
<label>Username</label><br>
<input name="username" style="width:100%;padding:10px;margin:6px 0 14px;border-radius:6px;border:1px solid #374151">
<label>Password</label><br>
<input name="password" type="password" style="width:100%;padding:10px;margin:6px 0 18px;border-radius:6px;border:1px solid #374151">
<button style="width:100%;padding:11px;background:#2563eb;color:white;border:0;border-radius:6px">Sign in</button>
</form>
</div>
</body>
</html>"""

def log_event(event):
    event["time"] = datetime.now(timezone.utc).isoformat()
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    print("[WEB-TRAP]", json.dumps(event), flush=True)

def detect_attack(text):
    low = text.lower()
    if "union select" in low or "or 1=1" in low or "' or '" in low or "--" in low:
        return "sql_injection"
    if "<script" in low or "onerror=" in low or "javascript:" in low:
        return "xss"
    if "../" in low or "..\\" in low or "/etc/passwd" in low:
        return "path_traversal"
    return "credential_attempt"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_page(self, message="", status=200):
        body = LOGIN_PAGE.replace("MESSAGE", message).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.52 (Ubuntu)")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        attack = detect_attack(self.path)
        log_event({"event": "web_probe", "session": uuid.uuid4().hex[:8], "ip": self.client_address[0], "method": "GET", "path": self.path, "user_agent": self.headers.get("User-Agent", ""), "attack_type": attack})
        if path == "/.env":
            body = b"APP_ENV=production\nDB_HOST=10.0.1.24\nDB_USER=admin\nDB_PASSWORD=decoy_password_change_me\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_page()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode(errors="ignore")
        form = parse_qs(raw)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        attack = detect_attack(username + " " + password + " " + self.path)
        log_event({"event": "web_login_attempt", "session": uuid.uuid4().hex[:8], "ip": self.client_address[0], "method": "POST", "path": self.path, "username": username, "password_attempt": password, "user_agent": self.headers.get("User-Agent", ""), "attack_type": attack})
        self.send_page("Invalid username or password", status=401)

def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("TrapMind Web honeypot listening on port", PORT, flush=True)
    print("Local test: http://127.0.0.1:8080/login", flush=True)
    server.serve_forever()

main()
