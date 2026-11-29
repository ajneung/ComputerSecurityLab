#!/usr/bin/env bash
# BSCS3114 shared helpers. Source it:  . ~/bscs3114-labs/common/bscs.sh
# The student ID is stored once (chapter 0, setup-student.sh) in ~/.bscs3114/sid
BSCS_DIR="$HOME/.bscs3114"

bscs_sid() {
  if [[ -s "$BSCS_DIR/sid" ]]; then
    cat "$BSCS_DIR/sid"
  else
    echo "ERROR: student ID not set - run ~/bscs3114-labs/ch00/setup-student.sh <student-id> first" >&2
    return 1
  fi
}

# bscs_flag <tag>  ->  FLAG{<tag>_<10 hex>} unique for this student and this VM
bscs_flag() {
  local tag="$1" sid
  sid="$(bscs_sid)" || return 1
  local h
  h="$(printf '%s:%s:%s' "$sid" "$(cat /etc/machine-id)" "$tag" | sha256sum | cut -c1-10)"
  printf 'FLAG{%s_%s}' "$tag" "$h"
}
