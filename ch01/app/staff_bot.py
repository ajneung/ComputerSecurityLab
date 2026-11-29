"""Simulated NorthStar staff member who logs in to the portal every few seconds (BSCS3114 Ch.1)."""
import http.cookiejar
import os
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

TARGET = os.environ.get("TARGET", "172.30.1.10")
TLS = os.environ.get("TLS", "0") == "1"
TARGET_NAME = os.environ.get("TARGET_NAME", "shop.northstar.test")
# with HTTPS the client uses the host name that appears in the certificate (sent as SNI)
BASE = f"https://{TARGET_NAME}" if TLS else f"http://{TARGET}"
ACCOUNTS = [("somchai.k", "Summer2026!")] * 5 + [("it-admin", os.environ.get("ADMIN_PASS", "FLAG{http_is_a_postcard}"))]


def opener():
    handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if TLS:
        ctx = ssl.create_default_context(cafile="/certs/shop.crt")  # trust the lab certificate
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def visit():
    user, pw = random.choice(ACCOUNTS)
    o = opener()
    o.open(BASE + "/").read()
    data = urllib.parse.urlencode({"username": user, "password": pw}).encode()
    o.open(BASE + "/login", data=data).read()          # redirect -> /orders
    try:
        o.open(BASE + "/admin").read()
    except urllib.error.HTTPError as e:
        e.read()
    o.open(BASE + "/logout").read()
    print(f"{time.strftime('%H:%M:%S')} {user} visited {BASE}", flush=True)


if __name__ == "__main__":
    time.sleep(3)
    while True:
        try:
            visit()
        except Exception as e:  # keep the simulation alive while students restart things
            print("bot error:", e, flush=True)
        time.sleep(int(os.environ.get("INTERVAL", "6")))
