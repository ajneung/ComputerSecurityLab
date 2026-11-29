"""NorthStar Shop staff portal (fictional company) - BSCS3114 Chapter 1 lab target.

Deliberately simple, standard-library only.
  TLS=0 : plain HTTP on :80            (Lab Part 1 - Break & Observe)
  TLS=1 : HTTPS on :443, :80 redirects (Lab Part 2 - Fix & Defend)
Demonstrates AAA: Authentication (/login), Authorization (/admin needs role=admin),
Accounting (every request is logged to stdout -> `docker logs ch01-shop`).
"""
import html
import http.server
import os
import secrets
import ssl
import threading
import time
import urllib.parse

USERS = {  # username: (password, role)  -- fictional lab accounts
    "somchai.k": ("Summer2026!", "staff"),
    "it-admin": (os.environ.get("ADMIN_PASS", "FLAG{http_is_a_postcard}"), "admin"),
}
ORDERS = [
    ("NS-24051", "Pimchanok S.", "08x-xxx-4417", "Bluetooth speaker", "1,290"),
    ("NS-24052", "Arthit W.", "09x-xxx-1180", "USB-C hub", "890"),
    ("NS-24053", "Kanokwan P.", "06x-xxx-9023", "Mechanical keyboard", "2,450"),
]
SESSIONS = {}  # sid -> username
TLS = os.environ.get("TLS", "0") == "1"


def log(client, msg):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} ACCT {client} {msg}", flush=True)


def page(title, body):
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:sans-serif;margin:2em;background:#f4f6fb}}
.card{{background:#fff;padding:1.5em;border-radius:8px;max-width:640px}}
table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:4px 8px}}</style></head>
<body><div class="card"><h2>NorthStar Shop &mdash; {title}</h2>{body}</div></body></html>""".encode()


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "NorthStarPortal/1.0"

    def log_message(self, fmt, *args):  # quiet default log; we keep our own accounting log
        pass

    def user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid" and v in SESSIONS:
                return SESSIONS[v]
        return None

    def send(self, code, body, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if TLS:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = self.user()
        client = self.client_address[0]
        if self.path == "/":
            self.send(200, page("Staff Login", """<form method="post" action="/login">
<p>Username <input name="username"></p><p>Password <input name="password" type="password"></p>
<p><button>Login</button></p></form>"""))
        elif self.path == "/orders":
            if not u:
                log(client, f"DENY /orders (not authenticated)")
                return self.send(401, page("Unauthorized", "<p>Please log in.</p>"))
            rows = "".join(f"<tr>{''.join(f'<td>{html.escape(c)}</td>' for c in o)}</tr>" for o in ORDERS)
            log(client, f"user={u} GET /orders")
            self.send(200, page("Today's Orders", f"<p>Logged in as {html.escape(u)}</p><table>"
                      "<tr><th>Order</th><th>Customer</th><th>Phone</th><th>Item</th><th>THB</th></tr>"
                      f"{rows}</table>"))
        elif self.path == "/admin":
            role = USERS.get(u, (None, None))[1]
            if role != "admin":
                log(client, f"DENY user={u} GET /admin (role={role})")
                return self.send(403, page("Forbidden", "<p>Admin role required.</p>"))
            log(client, f"user={u} GET /admin")
            self.send(200, page("Admin", "<p>Payment gateway key: <code>pk_lab_7f3a91</code></p>"))
        elif self.path == "/logout":
            self.send(302, b"", {"Location": "/", "Set-Cookie": "sid=; Max-Age=0"})
        else:
            self.send(404, page("Not found", ""))

    def do_POST(self):
        client = self.client_address[0]
        if self.path != "/login":
            return self.send(404, page("Not found", ""))
        n = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        name = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if name in USERS and secrets.compare_digest(USERS[name][0], pw):
            sid = secrets.token_hex(16)
            SESSIONS[sid] = name
            log(client, f"LOGIN OK user={name}")
            flags = "HttpOnly; SameSite=Lax" + ("; Secure" if TLS else "")
            self.send(302, b"", {"Location": "/orders", "Set-Cookie": f"sid={sid}; {flags}"})
        else:
            log(client, f"LOGIN FAIL user={name}")
            self.send(401, page("Login failed", "<p>Invalid credentials.</p>"))


class Redirect(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(301)
        self.send_header("Location", f"https://{self.headers.get('Host', '').split(':')[0]}{self.path}")
        self.end_headers()

    do_POST = do_HEAD = do_GET


def main():
    if TLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain("/certs/shop.crt", "/certs/shop.key")
        httpsd = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
        httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
        threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", 80), Redirect).serve_forever,
                         daemon=True).start()
        print("NorthStar portal: HTTPS on :443 (HTTP :80 -> redirect)", flush=True)
        httpsd.serve_forever()
    else:
        print("NorthStar portal: plain HTTP on :80", flush=True)
        http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()


if __name__ == "__main__":
    main()
