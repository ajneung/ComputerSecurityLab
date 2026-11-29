#!/usr/bin/env bash
# BSCS3114 - Chapter 0 : register your student ID on this Kali VM
# usage:   ./setup-student.sh <student-id>
# effect:  hostname becomes kali-<student-id>  (shown in every terminal prompt / screenshot)
#          the ID is saved in ~/.bscs3114/sid for the lab scripts of every chapter
set -euo pipefail

SID="${1:-}"
if [[ ! "$SID" =~ ^[0-9]{8,13}$ ]]; then
  echo "usage: $0 <student-id>   (digits only, e.g. 6512345678)"
  exit 1
fi

mkdir -p "$HOME/.bscs3114"
echo "$SID" > "$HOME/.bscs3114/sid"

NEW="kali-$SID"
OLD="$(hostname)"

# map both names first so sudo can still resolve the host name during the change
set_hosts() {
  if grep -qE '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
    sudo sed -i -E "s/^127\.0\.1\.1[[:space:]].*/127.0.1.1\t$1/" /etc/hosts
  else
    printf '127.0.1.1\t%s\n' "$1" | sudo tee -a /etc/hosts >/dev/null
  fi
}
set_hosts "$NEW $OLD"
sudo hostnamectl set-hostname "$NEW"
set_hosts "$NEW"

echo "student ID : $SID"
echo "hostname   : $OLD -> $NEW"
echo "Close this terminal and open a new one: the prompt will show kali@$NEW"
