#!/usr/bin/env python3
"""BSCS3114 Chapter 13 (Capstone) - NorthStar Shop target that CHAINS the whole
course: recon -> web exploitation (SQLi) -> post-exploitation (LFI) -> crown jewel.
Standard-library only (no pip), runs on your own Host-only lab network.

  GET  /                   storefront
  POST /login user,pass    SQL injection -> admin reveals FOOTHOLD flag + next hint
  GET  /admin              admin dashboard (needs the admin cookie from /login)
  GET  /backup?file=       reads a backup file - vulnerable to path traversal (LFI)
"""
import os, sqlite3, base64, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FOOTHOLD = os.environ.get("FLAG_FOOTHOLD", "FLAG{run_start_sh}")
CROWN = os.environ.get("FLAG_CROWN", "FLAG{run_start_sh}")
os.makedirs("/srv/backups", exist_ok=True)
os.makedirs("/srv/secret", exist_ok=True)
open("/srv/backups/notes.txt", "w").write(
    "NorthStar ops notes\n- nightly DB dump to /srv/backups\n"
    "- crown data kept in /srv/secret/crown.txt\n")
open("/srv/secret/crown.txt", "w").write("CROWN JEWEL - customer master key\n" + CROWN + "\n")
ADMIN_COOKIE = base64.b64encode(b"role=admin").decode()

HOME = ("<!doctype html><title>NorthStar Shop</title><h2>NorthStar Shop</h2>"
        "<form method=post action=/login>user <input name=user> pass <input name=pass>"
        "<button>login</button></form><p>staff area: <a href=/admin>/admin</a></p>")


def query_user(u, p):
    c = sqlite3.connect(":memory:")
    c.executescript("CREATE TABLE users(user TEXT, pass TEXT, role TEXT);"
                    "INSERT INTO users VALUES ('admin','N0rth*Star*Ops','admin'),('alice','alice123','user');")
    q = "SELECT user, role FROM users WHERE user='%s' AND pass='%s'" % (u, p)  # VULN: SQLi
    return q, c.execute(q).fetchone()


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/plain", cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if cookie:
            self.send_header("Set-Cookie", "session=" + cookie)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            return self._send(200, HOME, "text/html")
        if u.path == "/admin":
            ck = self.headers.get("Cookie", "")
            if ("session=" + ADMIN_COOKIE) not in ck:
                return self._send(403, "403 - admin session required (get in via /login)\n")
            return self._send(200, "NorthStar admin dashboard\n"
                              "backups are served at:  /backup?file=notes.txt\n"
                              "(ops note: crown data is in /srv/secret/crown.txt - keep it off the web!)\n")
        if u.path == "/backup":
            name = urllib.parse.parse_qs(u.query).get("file", ["notes.txt"])[0]
            path = "/srv/backups/" + name                # VULN: no sanitisation -> LFI
            try:
                return self._send(200, open(path).read())
            except (FileNotFoundError, IsADirectoryError, PermissionError):
                return self._send(404, "no such backup\n")
        return self._send(404, "not found\n")

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path != "/login":
            return self._send(404, "not found\n")
        n = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        u = form.get("user", [""])[0]
        p = form.get("pass", [""])[0]
        try:
            _, row = query_user(u, p)
        except sqlite3.Error as e:
            return self._send(500, f"SQL error: {e}\n")
        if not row:
            return self._send(401, "login failed\n")
        user, role = row
        body = f"logged in as {user} (role={role})\n"
        if role == "admin":
            body += f"FOOTHOLD: {FOOTHOLD}\nnext: visit /admin  (your session cookie is now set)\n"
            return self._send(200, body, cookie=ADMIN_COOKIE)
        return self._send(200, body)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
