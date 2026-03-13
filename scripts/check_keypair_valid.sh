#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <private_key_file>"
  exit 1
fi

PRIVATE_KEY="$1"

chmod 600 "$PRIVATE_KEY"
ssh-keygen -y -f "$PRIVATE_KEY" | diff -b - "$PRIVATE_KEY.pub"
