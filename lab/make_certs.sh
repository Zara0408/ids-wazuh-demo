#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/certs"
for name in victim c2; do
  if [ "$name" = victim ]; then cn=shop.lab.local; else cn=update.lab.local; fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$name.key" -out "$name.crt" -days 30 -subj "/CN=$cn" 2>/dev/null
done
chmod 644 *.key *.crt
ls -l
