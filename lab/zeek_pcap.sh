#!/usr/bin/env bash
# Fait analyser une capture par Zeek (Docker) : conn.log et ssl.log en JSON.
# Usage : ./zeek_pcap.sh <nom>
set -euo pipefail
NAME=${1:?nom de la capture}
cd "$(dirname "$0")"
mkdir -p "captures/zeek/$NAME"
docker run --rm -v "$PWD/captures":/data -w "/data/zeek/$NAME" zeek/zeek \
  zeek -C -r "/data/$NAME.pcap" LogAscii::use_json=T
ls -l "captures/zeek/$NAME"
