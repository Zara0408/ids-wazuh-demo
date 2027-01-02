#!/usr/bin/env bash
# Enregistre une capture du laboratoire : trafic normal en continu + 4 attaques à la suite.
# Usage : ./run_lab.sh <nom> <profil A|B|C>      (à lancer en root, laboratoire démarré)
set -euo pipefail
NAME=${1:?nom de la capture (ex. train_a)}
PROFILE=${2:?profil A, B ou C}
cd "$(dirname "$0")"
mkdir -p captures
ATT=172.28.0.50
VIC=172.28.0.10
C2=172.28.0.20

case "$PROFILE" in
  A) BEACON="--interval 5 --jitter 0.1"; SNI_B=""; FLOOD="--rate 150 --workers 8"
     BRUTE="--rate 12 --workers 4"; SCAN="--ports 1024 --workers 64 --timeout 0.3" ;;
  B) BEACON="--interval 7 --jitter 0.2"; SNI_B="--sni cdn.update-check.example"
     FLOOD="--rate 300 --workers 12"; BRUTE="--rate 20 --workers 6"
     SCAN="--ports 2000 --workers 64 --timeout 0.3" ;;
  C) BEACON="--interval 9 --jitter 0.3"; SNI_B="--sni api.telemetry-sync.example"
     FLOOD="--rate 80 --workers 6"; BRUTE="--rate 8 --workers 4"
     SCAN="--ports 500 --workers 16 --timeout 0.5" ;;
  *) echo "profil inconnu : $PROFILE"; exit 1 ;;
esac

SCEN="captures/$NAME.scenarios.jsonl"
: > "$SCEN"
mark() { # mark <scénario> <début> <fin>
  printf '{"scenario":"%s","start":%s,"end":%s,"src":"%s"}\n' "$1" "$2" "$3" "$ATT" >> "$SCEN"
}
run_attack() { # run_attack <scénario> <commande...>
  local sc=$1; shift
  local t0 t1
  t0=$(date +%s.%N)
  docker compose exec -T attacker python /lab/attacks.py "$@" || true
  t1=$(date +%s.%N)
  mark "$sc" "$t0" "$t1"
}

tcpdump -i idslab0 -U -w "captures/$NAME.pcap" 2>/dev/null &
TCPD=$!
trap 'kill $TCPD 2>/dev/null || true' EXIT
sleep 2

docker compose exec -T benign python /lab/benign.py --duration 270 &
BEN=$!

sleep 20
# shellcheck disable=SC2086
run_attack tls_beacon beacon --host $C2 --duration 90 $BEACON $SNI_B
sleep 20
# shellcheck disable=SC2086
run_attack tls_flood flood --host $VIC --duration 20 $FLOOD
sleep 20
# shellcheck disable=SC2086
run_attack https_bruteforce bruteforce --host $VIC --duration 40 $BRUTE
sleep 20
# shellcheck disable=SC2086
run_attack port_scan scan --host $VIC $SCAN

wait $BEN || true
sleep 3
kill $TCPD 2>/dev/null || true
trap - EXIT
echo "capture terminée : lab/captures/$NAME.pcap ($(wc -l < "$SCEN") attaques notées)"
