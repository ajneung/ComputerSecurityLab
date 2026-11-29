#!/usr/bin/env bash
# BSCS3114 - Chapter 0 : Lab Readiness Check
# usage:   ./labcheck.sh <metasploitable2-ip>
# example: ./labcheck.sh 192.168.56.101
# (run ./setup-student.sh <student-id> once before this script)
set -u
. "$(dirname "$0")/../common/bscs.sh"

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "usage: $0 <metasploitable2-ip>"
  exit 1
fi
SID="$(bscs_sid 2>/dev/null || true)"

PASS=0; FAIL=0
ok()  { printf "  [\e[32mPASS\e[0m] %s\n" "$1"; PASS=$((PASS+1)); }
bad() { printf "  [\e[31mFAIL\e[0m] %s\n         -> %s\n" "$1" "$2"; FAIL=$((FAIL+1)); }

echo "== BSCS3114 Lab Readiness Check =="

# 0) student ID registered and hostname set
if [[ -n "$SID" && "$(hostname)" == "kali-$SID" ]]; then
  ok "student ID $SID registered, hostname $(hostname)"
else
  bad "student ID not registered or hostname not kali-<student-id>" "run ./setup-student.sh <student-id> and open a new terminal"
fi

# 1) Kali release
. /etc/os-release
if [[ "${ID:-}" == "kali" ]]; then
  ok "OS: ${PRETTY_NAME} (${VERSION_ID:-rolling})"
else
  bad "OS is not Kali Linux" "use the Kali Linux VM from chapter 0"
fi

# 2) default password must be changed (reads /etc/shadow through sudo)
HASH="$(sudo awk -F: -v u="$USER" '$1==u{print $2}' /etc/shadow 2>/dev/null)"
if [[ -n "$HASH" ]] && perl -e 'exit(crypt($ARGV[1],$ARGV[0]) eq $ARGV[0] ? 1 : 0)' "$HASH" "kali"; then
  ok "default password of user '$USER' has been changed"
else
  bad "user '$USER' still uses the default password" "run: passwd"
fi

# 3) Docker without sudo + compose plugin
if docker info >/dev/null 2>&1; then
  ok "Docker Engine $(docker version --format '{{.Server.Version}}' 2>/dev/null) works without sudo"
else
  bad "cannot talk to Docker" "install docker.io, add user to group docker, log out and in"
fi
if docker compose version >/dev/null 2>&1; then
  ok "Docker Compose $(docker compose version --short 2>/dev/null)"
else
  bad "docker compose not found" "install package docker-compose"
fi

# 4) host-only interface in 192.168.56.0/24
HOIP="$(ip -4 -o addr show | awk '{print $4}' | grep -E '^192\.168\.56\.' | head -n1)"
if [[ -n "$HOIP" ]]; then
  ok "host-only interface: $HOIP"
else
  bad "no address in 192.168.56.0/24" "set VirtualBox Adapter 2 = Host-only Adapter"
fi

# 5) internet through NAT
if curl -s -m 8 -o /dev/null -w '%{http_code}' https://www.kali.org | grep -qE '^(2|3)'; then
  ok "internet access through NAT"
else
  bad "no internet access" "check Adapter 1 (NAT) and DNS"
fi

# 6) target VM reachable on the isolated network only
if [[ "$TARGET" =~ ^192\.168\.56\.[0-9]+$ ]] && ping -c 2 -W 2 "$TARGET" >/dev/null 2>&1; then
  ok "target $TARGET reachable on the host-only network"
else
  bad "target unreachable or outside 192.168.56.0/24" \
      "start Metasploitable2 (Adapter 1 = Host-only) and read its IP with ifconfig"
fi

echo "------------------------------------------"
echo "  PASS: $PASS   FAIL: $FAIL"
if [[ $FAIL -eq 0 ]]; then
  echo "  $(bscs_flag lab_ready)"
  echo "  Submit a screenshot of this screen with your FLAG."
fi
