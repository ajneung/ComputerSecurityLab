#!/usr/bin/env bash
# BSCS3114 Chapter 10 - generate YOUR personal incident logs in ./logs
#   logs/auth.log     SSH logins: normal traffic + a brute-force that SUCCEEDS   - Lab Part 1
#   logs/access.log   web access log: normal traffic + the attacker's requests   - Lab Part 1 / CTF
# One attacker IP ties both logs together. Find it, and detect.py gives your FLAG.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
export BSCS_SEED="$(printf '%s:%s:ch10' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag spotted_the_intruder_in_the_logs)"
mkdir -p logs
python3 - <<'PY'
import os, random, datetime
rnd = random.Random(int(os.environ["BSCS_SEED"], 16))

# the attacker's source IP (deterministic, public range) and some legit internal IPs
attacker = f"203.0.113.{rnd.randint(20,250)}"
legit = [f"192.168.56.{n}" for n in (12, 23, 41, 55)] + ["10.10.0.7", "10.10.0.9"]
users = ["alice", "bob", "deploy", "carol"]
open("logs/.attacker", "w").write(attacker + "\n")

t = datetime.datetime(2026, 11, 28, 1, 0, 0)
def stamp(dt): return dt.strftime("%b %d %H:%M:%S")

auth, access = [], []

# ---- build a plausible mix of events over a few hours -----------------------
events = []
# normal successful logins scattered through the night
for _ in range(60):
    dt = t + datetime.timedelta(seconds=rnd.randint(0, 5*3600))
    ip, u = rnd.choice(legit), rnd.choice(users)
    events.append((dt, "auth", f"Accepted password for {u} from {ip} port {rnd.randint(40000,60000)} ssh2"))
# a little normal failure noise
for _ in range(25):
    dt = t + datetime.timedelta(seconds=rnd.randint(0, 5*3600))
    ip, u = rnd.choice(legit), rnd.choice(users)
    events.append((dt, "auth", f"Failed password for {u} from {ip} port {rnd.randint(40000,60000)} ssh2"))
# THE ATTACK: a burst of failed SSH logins from the attacker, then one success
bt = t + datetime.timedelta(seconds=rnd.randint(2*3600, 3*3600))
for i in range(42):
    dt = bt + datetime.timedelta(seconds=i*3)
    u = rnd.choice(users + ["root", "admin", "test"])
    events.append((dt, "auth", f"Failed password for {u} from {attacker} port {rnd.randint(40000,60000)} ssh2"))
events.append((bt + datetime.timedelta(seconds=42*3),
               "auth", f"Accepted password for deploy from {attacker} port {rnd.randint(40000,60000)} ssh2"))

# web traffic: lots of normal, plus the attacker's recon + SQLi + admin hit
paths = ["/", "/products", "/cart", "/search?q=chair", "/login", "/static/app.js", "/invoice?id=1001"]
for _ in range(120):
    dt = t + datetime.timedelta(seconds=rnd.randint(0, 5*3600))
    ip = rnd.choice(legit); p = rnd.choice(paths)
    events.append((dt, "access", f'{ip} - - [{dt.strftime("%d/%b/%Y:%H:%M:%S")} +0700] "GET {p} HTTP/1.1" 200 {rnd.randint(200,4000)}'))
atk_reqs = [
    ("GET", "/search?q=%27%20OR%20%271%27=%271", 500),
    ("GET", "/invoice?id=1003", 200),
    ("POST", "/login", 200),
    ("GET", "/admin", 200),
    ("GET", "/..%2f..%2fetc%2fpasswd", 404),
]
for i, (m, p, code) in enumerate(atk_reqs):
    dt = bt + datetime.timedelta(seconds=200 + i*20)
    events.append((dt, "access", f'{attacker} - - [{dt.strftime("%d/%b/%Y:%H:%M:%S")} +0700] "{m} {p} HTTP/1.1" {code} {rnd.randint(200,9000)}'))

events.sort(key=lambda e: e[0])
for dt, kind, msg in events:
    line = (f"{stamp(dt)} northstar sshd[{rnd.randint(800,9000)}]: {msg}"
            if kind == "auth" else msg)
    (auth if kind == "auth" else access).append(line)

open("logs/auth.log", "w").write("\n".join(auth) + "\n")
open("logs/access.log", "w").write("\n".join(access) + "\n")
open("work_answers", "w")  # placeholder to keep paths simple
os.makedirs("work", exist_ok=True)
open("work/.answers", "w").write(f"{attacker}\n{os.environ['BSCS_FLAG']}\n"); os.chmod("work/.answers", 0o600)
os.remove("work_answers")
print(f"created: logs/auth.log ({len(auth)} lines)  logs/access.log ({len(access)} lines)")
print("An intruder is hidden in these logs. Find the attacker IP, then run detect.py.")
PY
