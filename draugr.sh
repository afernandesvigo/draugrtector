#!/bin/bash
# DraugrTector launcher.
#   ./draugr.sh up eth      Ethereum node (internet). Needs TRAP_HOST, PUBLIC_IP, CERT, KEY.
#   ./draugr.sh up shop     Web shop evaluated in the paper (lab only). Needs TRAP_HOST, HONEYPOT_DOMAIN, target/pki/hoja.{crt,key}.
#   ./draugr.sh down <flavour> | status <flavour> | alerts
# The flavour can also come from FLAVOUR. Run as root so deploy/fw.sh can block the honeypot's outbound traffic.
set -e
cd "$(dirname "$0")"
acc=${1:-}; fl=${2:-${FLAVOUR:-}}
uso() { sed -n 2,7p "$0" | sed 's/^# \{0,1\}//'; exit 1; }
need() { for v in "$@"; do [ -n "${!v}" ] || { echo "error: set $v"; exit 1; }; done; }
[ "$acc" = alerts ] && { mkdir -p logs; touch logs/alerts.jsonl; exec tail -n 50 -F logs/alerts.jsonl; }
case "$fl" in eth|shop) ;; *) uso;; esac
case "$acc" in
  up)
    need TRAP_HOST
    if [ "$fl" = eth ]; then
      need PUBLIC_IP CERT KEY
      for f in "$CERT" "$KEY"; do [ -r "$f" ] || { echo "error: cannot read $f"; exit 1; }; done
    else
      need HONEYPOT_DOMAIN
      [ -f target/pki/hoja.crt ] && [ -f target/pki/hoja.key ] || { echo "error: no certificate in target/pki (see target/gen_pki.sh)"; exit 1; }
    fi
    if [ "$(id -u)" = 0 ]; then deploy/fw.sh; else echo "warning: not root; run deploy/fw.sh as root, or the honeypot can open outbound connections"; fi
    other=$([ "$fl" = eth ] && echo shop || echo eth)
    docker compose --profile "$other" stop "$other" 2>/dev/null || true
    docker compose --profile "$fl" up -d --build
    ;;
  down)   docker compose --profile "$fl" down ;;
  status) docker compose --profile "$fl" ps ;;
  *) uso ;;
esac
