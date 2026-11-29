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
sudo hostnamectl set-hostname "$NEW"
# keep sudo and local name resolution working with the new name
if grep -qE "^127\.0\.1\.1\s" /etc/hosts; then
  sudo sed -i -E "s/^127\.0\.1\.1\s.*/127.0.1.1\t$NEW/" /etc/hosts
else
  echo -e "127.0.1.1\t$NEW" | sudo tee -a /etc/hosts >/dev/null
fi

echo "student ID : $SID"
echo "hostname   : $OLD -> $NEW"
echo "Close this terminal and open a new one: the prompt will show kali@$NEW"
