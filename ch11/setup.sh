#!/usr/bin/env bash
# BSCS3114 Chapter 11 - stage an INERT sample + a post-incident scene to ANALYSE.
# Nothing here executes or encrypts anything. Every file is static data for a
# defender to inspect (static + dynamic-report analysis) and to recover from.
#
#   samples/suspicious.bin   an inert artifact (bytes only, no code) to analyse  - static analysis
#   intel/known_bad.sha256   a local threat-intel hash list                      - static analysis
#   reports/sandbox_report.txt  a PRE-RECORDED sandbox behaviour report          - dynamic analysis
#   sandbox/victim/*         a staged post-incident scene (inert .locked files)  - recovery
#   sandbox/backup/*         clean copies for recovery                           - defense
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
export BSCS_SEED="$(printf '%s:%s:ch11' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag read_the_malware_before_you_run_it)"
rm -rf samples intel reports sandbox work
mkdir -p samples intel reports sandbox/victim sandbox/backup work

python3 - <<'PY'
import os, base64, json, hashlib
seed = os.environ["BSCS_SEED"]

# --- the indicators an analyst wants to recover from the sample (incl. the flag) ---
indicators = {
    "family": "NorthLock (lab-simulated, non-functional)",
    "marker_extension": ".locked",
    "contact_url": f"hxxp://northlock-{seed[:6]}[.]example[.]test/info",   # defanged, fake
    "note_filename": "READ_ME_RECOVERY.txt",
    "flag": os.environ["BSCS_FLAG"],
}
cfg_b64 = base64.b64encode(json.dumps(indicators).encode()).decode()

# --- build an INERT sample: bytes + readable strings + the base64 indicator block.
#     It contains NO executable logic; it is only data to be inspected. ---
rng = int(seed, 16)
filler = bytes((rng >> (i % 48)) & 0xFF for i in range(256))      # deterministic junk bytes
parts = [
    b"LABSAMPLE\x00inert artifact - analysis only, not executable\n",
    filler,
    b"\n--strings--\n",
    b"sample.family=NorthLock\n",
    b"indicator.ext=.locked\n",
    b"indicator.cfg=" + cfg_b64.encode() + b"\n",
    filler[::-1],
]
open("samples/suspicious.bin", "wb").write(b"".join(parts))

# --- local threat-intel list: include THIS sample's hash so the check "hits" ---
h = hashlib.sha256(open("samples/suspicious.bin", "rb").read()).hexdigest()
open("intel/known_bad.sha256", "w").write(
    "d41d8cd98f00b204e9800998ecf8427e00000000000000000000000000000000  old-worm\n"
    f"{h}  NorthLock-lab-sample\n"
    "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888  trojan-x\n")

# --- a PRE-RECORDED sandbox behaviour report (just text; nothing was run here) ---
open("reports/sandbox_report.txt", "w").write(f"""NorthStar SOC - automated sandbox report (pre-recorded, lab)
sample sha256 : {h}
verdict       : suspicious (ransomware-like behaviour pattern)
observed file activity:
  - enumerated files under the user's documents folder
  - wrote copies with extension '.locked' and deleted originals
  - dropped 'READ_ME_RECOVERY.txt' in each folder
observed network activity:
  - DNS lookup for northlock-{seed[:6]}.example.test  (contact/C2 pattern)
observed persistence:
  - attempted to add a scheduled task to re-run at login
note: run in an isolated sandbox only; never on a production host.
""")

# --- stage a post-incident scene (inert files; NOTHING was encrypted) ---
for f in ("invoices.csv", "customers.db", "report.docx", "photo.jpg"):
    open(f"sandbox/backup/{f}", "w").write(f"NorthStar Shop data: {f}\n")   # clean copy
    open(f"sandbox/victim/{f}.locked", "w").write("(inert placeholder representing an affected file)\n")
open("sandbox/victim/READ_ME_RECOVERY.txt", "w").write(
    "LAB ARTIFACT (simulated). In a real incident a ransom note would appear here.\n"
    "Recovery in this lab is done from backups - see ./restore.sh\n")

open("work/.answers", "w").write(os.environ["BSCS_FLAG"] + "\n"); os.chmod("work/.answers", 0o600)
print("staged: samples/suspicious.bin  intel/known_bad.sha256  reports/sandbox_report.txt")
print("        sandbox/victim (post-incident)  sandbox/backup (clean)")
print("Analyse the sample WITHOUT running it:  python3 analyze.py ioc samples/suspicious.bin")
PY
