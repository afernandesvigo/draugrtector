#!/bin/bash
# DraugrTector launcher. Run it as root from the folder where it lives. See MANUAL.es.md.
#   ./draugr.sh setup      asks a few questions and writes draugr.env
#   ./draugr.sh check      checks everything before starting (Docker, certificate, DNS, ports)
#   ./draugr.sh up         starts the honeypot, the live detector and the panel
#   ./draugr.sh status     shows whether it is running and the last detection
#   ./draugr.sh panel      explains how to open the panel from your computer
#   ./draugr.sh alerts     prints detections as they happen (Ctrl+C to leave)
#   ./draugr.sh down       stops everything
# Settings come from draugr.env (see draugr.env.example). The old form "./draugr.sh up eth|shop" with
# environment variables still works. Messages follow $LANG; force them with DRAUGR_LANG=es or en.
set -e
cd "$(dirname "$0")"
LNG=${DRAUGR_LANG:-$(case "${LANG:-}" in es*) echo es;; *) echo en;; esac)}
t() { if [ "$LNG" = es ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m✘\033[0m %s\n' "$*"; ERR=$((ERR+1)); }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
title(){ printf '\n\033[1m%s\033[0m\n' "$*"; }
ERR=0
ENVF=draugr.env
if [ -f "$ENVF" ]; then set -a; . "./$ENVF"; set +a; fi
acc=${1:-help}
FLAVOUR=${2:-${FLAVOUR:-}}
PANEL_PORT=${PANEL_PORT:-8765}
export FLAVOUR PANEL_PORT

ports_of() { [ "$1" = eth ] && echo "443 8545 2375 6379 9200 30303" || echo "80 443 6379 9200 2375"; }
running() { [ -n "$(docker compose --profile "${FLAVOUR:-eth}" ps -q 2>/dev/null)" ]; }
ask() { local v; read -r -p "$1 [$2]: " v </dev/tty; printf '%s' "${v:-$2}"; }

need_flavour() {
  case "$FLAVOUR" in eth|shop) ;; *)
    echo "$(t "Falta el sabor. Ejecuta primero: ./draugr.sh setup   (o indica: ./draugr.sh $acc eth|shop)" \
              "No flavour set. Run ./draugr.sh setup first   (or give it: ./draugr.sh $acc eth|shop)")"; exit 1;; esac
}

setup() {
  title "$(t 'Configuración de DraugrTector' 'DraugrTector setup')"
  if [ -f "$ENVF" ]; then
    r=$(ask "$(t "Ya existe $ENVF. ¿Sobrescribir? (s/n)" "$ENVF exists. Overwrite? (y/n)")" n)
    case "$r" in s|S|y|Y) ;; *) echo "$(t 'Sin cambios.' 'Nothing changed.')"; exit 0;; esac
  fi
  fl=$(ask "$(t 'Sabor: eth (nodo Ethereum, para internet) o shop (tienda web, solo laboratorio)' 'Flavour: eth (Ethereum node, internet) or shop (web shop, lab only)')" eth)
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')
  if [ "$fl" = eth ]; then
    node=""
    while [ -z "$node" ]; do node=$(ask "$(t 'Nombre DNS del nodo (ej. eth.midominio.es)' 'DNS name of the node (e.g. eth.example.org)')" ""); done
    parent=${node#*.}; [ "$parent" = "$node" ] || [ "${parent#*.}" = "$parent" ] && parent=$node
    trap=$(ask "$(t 'Nombre DNS del host trampa (distinto del nodo)' 'DNS name of the trap host (not the node name)')" "signer.$parent")
    pub=$(ask "$(t 'IPv4 pública de este servidor' 'Public IPv4 of this server')" "$ip")
    cert=$(ask "$(t 'Certificado (fullchain)' 'Certificate (fullchain)')" "/etc/letsencrypt/live/$node/fullchain.pem")
    key=$(ask "$(t 'Clave privada' 'Private key')" "/etc/letsencrypt/live/$node/privkey.pem")
    cat > "$ENVF" <<EOF
# DraugrTector settings (written by ./draugr.sh setup). See draugr.env.example.
FLAVOUR=eth
NODE_NAME=$node
TRAP_HOST=$trap
PUBLIC_IP=$pub
CERT=$cert
KEY=$key
PANEL_PORT=8765
GIANT_PER_IP_DAY=3
GIANT_GB_DAY=40
EOF
  else
    dom=$(ask "$(t 'Dominio del honeypot (sirve www., api. y admin.)' 'Honeypot domain (serves www., api. and admin.)')" "example.org")
    trap=$(ask "$(t 'Nombre del host trampa' 'Trap host name')" "intranet.$dom")
    cat > "$ENVF" <<EOF
# DraugrTector settings (written by ./draugr.sh setup). See draugr.env.example.
FLAVOUR=shop
HONEYPOT_DOMAIN=$dom
TRAP_HOST=$trap
NODE_NAME=www.$dom
PANEL_PORT=8765
EOF
    [ -f target/pki/hoja.crt ] || echo "$(t "Falta el certificado. En laboratorio: target/gen_pki.sh www.$dom api.$dom admin.$dom $trap" \
                                            "No certificate yet. In a lab: target/gen_pki.sh www.$dom api.$dom admin.$dom $trap")"
  fi
  chmod 600 "$ENVF"
  echo "$(t "Guardado en $ENVF. Ahora: ./draugr.sh check" "Saved to $ENVF. Next: ./draugr.sh check")"
}

check() {
  need_flavour
  title "$(t "Comprobación (sabor $FLAVOUR)" "Checks (flavour $FLAVOUR)")"
  if command -v docker >/dev/null; then ok "Docker $(docker version -f '{{.Server.Version}}' 2>/dev/null || echo '?')"
  else bad "$(t 'Docker no está instalado: https://docs.docker.com/engine/install/' 'Docker is not installed: https://docs.docker.com/engine/install/')"; fi
  if docker compose version >/dev/null 2>&1; then ok "Docker Compose $(docker compose version --short 2>/dev/null)"
  else bad "$(t 'Falta el plugin "docker compose" (v2)' 'The "docker compose" (v2) plugin is missing')"; fi
  if [ "$(id -u)" = 0 ]; then ok "$(t 'Ejecutando como root' 'Running as root')"
  else warn "$(t 'No eres root: no podré activar el cortafuegos del honeypot. Usa sudo.' 'Not root: the honeypot firewall cannot be set. Use sudo.')"; fi
  command -v iptables >/dev/null && ok "iptables" || bad "$(t 'Falta iptables' 'iptables is missing')"
  [ -n "$TRAP_HOST" ] && ok "$(t 'Host trampa' 'Trap host'): $TRAP_HOST" || bad "$(t 'Falta TRAP_HOST en draugr.env' 'TRAP_HOST missing in draugr.env')"
  if [ "$FLAVOUR" = eth ]; then
    for v in NODE_NAME PUBLIC_IP CERT KEY; do [ -n "${!v}" ] || bad "$(t "Falta $v en draugr.env" "$v missing in draugr.env")"; done
    [ "$TRAP_HOST" != "$NODE_NAME" ] || bad "$(t 'El host trampa no puede ser el nombre del nodo' 'The trap host must differ from the node name')"
    if [ -r "$CERT" ] && [ -r "$KEY" ]; then
      ok "$(t 'Certificado y clave legibles' 'Certificate and key readable')"
      if command -v openssl >/dev/null; then
        openssl x509 -in "$CERT" -noout -checkend 604800 >/dev/null && ok "$(t 'El certificado no caduca en 7 días' 'Certificate valid for 7+ days')" \
          || warn "$(t 'El certificado caduca en menos de 7 días (o ya caducó): certbot renew' 'Certificate expires within 7 days (or has expired): certbot renew')"
        openssl x509 -in "$CERT" -noout -checkhost "$NODE_NAME" 2>/dev/null | grep -q "does match" && ok "$(t "El certificado cubre $NODE_NAME" "Certificate covers $NODE_NAME")" \
          || bad "$(t "El certificado no cubre $NODE_NAME" "Certificate does not cover $NODE_NAME")"
      fi
    else bad "$(t "No puedo leer $CERT o $KEY. Sácalo con: certbot certonly --standalone -d $NODE_NAME" "Cannot read $CERT or $KEY. Get one with: certbot certonly --standalone -d $NODE_NAME")"; fi
    for h in "$NODE_NAME" "$TRAP_HOST"; do
      [ -n "$h" ] || continue
      a=$(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
      if echo " $a" | grep -q " $PUBLIC_IP "; then ok "$(t "DNS: $h apunta a $PUBLIC_IP" "DNS: $h points to $PUBLIC_IP")"
      else bad "$(t "DNS: $h no apunta a $PUBLIC_IP (resuelve a: ${a:-nada}). Crea un registro A." "DNS: $h does not point to $PUBLIC_IP (resolves to: ${a:-nothing}). Add an A record.")"; fi
    done
  else
    [ -n "$HONEYPOT_DOMAIN" ] && ok "$(t 'Dominio' 'Domain'): $HONEYPOT_DOMAIN" || bad "$(t 'Falta HONEYPOT_DOMAIN' 'HONEYPOT_DOMAIN missing')"
    [ -f target/pki/hoja.crt ] && [ -f target/pki/hoja.key ] && ok "$(t 'Certificado en target/pki' 'Certificate in target/pki')" \
      || bad "$(t 'Falta target/pki/hoja.crt o .key (en laboratorio: target/gen_pki.sh)' 'Missing target/pki/hoja.crt or .key (lab: target/gen_pki.sh)')"
    warn "$(t 'La tienda tiene credenciales débiles a propósito: solo en una red aislada.' 'The shop has weak credentials on purpose: isolated networks only.')"
  fi
  if running; then ok "$(t 'DraugrTector ya está en marcha (puertos en uso por él)' 'DraugrTector is already running (it holds the ports)')"
  else
    busy=""
    for p in $(ports_of "$FLAVOUR") "$PANEL_PORT"; do ss -ltnH "( sport = :$p )" 2>/dev/null | grep -q . && busy="$busy $p"; done
    [ -z "$busy" ] && ok "$(t 'Puertos libres' 'Ports free'): $(ports_of "$FLAVOUR") $PANEL_PORT" \
      || bad "$(t "Puertos ocupados por otro programa:$busy" "Ports in use by another program:$busy")"
  fi
  free=$(df -Pm . | awk 'NR==2{print $4}')
  [ "${free:-0}" -gt 2048 ] && ok "$(t "Espacio en disco: $free MB libres" "Disk space: $free MB free")" \
    || warn "$(t "Poco disco: $free MB libres. Los registros crecen con el tráfico." "Low disk: $free MB free. Logs grow with traffic.")"
  echo
  if [ $ERR -eq 0 ]; then echo "$(t 'Todo listo. Arranca con: ./draugr.sh up' 'All set. Start with: ./draugr.sh up')"
  else echo "$(t "$ERR problema(s) por resolver antes de arrancar." "$ERR problem(s) to fix before starting.")"; return 1; fi
}

panel_help() {
  host=${PUBLIC_IP:-$(hostname -f 2>/dev/null || hostname)}
  title "$(t 'Panel' 'Panel')"
  echo "$(t "El panel solo escucha en este servidor (127.0.0.1:$PANEL_PORT); nunca se publica en internet." \
            "The panel only listens on this server (127.0.0.1:$PANEL_PORT); it is never published on the internet.")"
  echo
  echo "$(t '1. En TU ordenador, abre una terminal y deja corriendo:' '1. On YOUR computer, open a terminal and leave this running:')"
  echo "     ssh -N -L $PANEL_PORT:127.0.0.1:$PANEL_PORT $(id -un)@$host"
  echo "$(t "2. Abre en el navegador:  http://localhost:$PANEL_PORT" "2. Open in your browser:  http://localhost:$PANEL_PORT")"
  echo
  echo "$(t 'Cierra la terminal del paso 1 cuando termines.' 'Close the terminal from step 1 when you are done.')"
}

status() {
  need_flavour
  title "$(t "Estado (sabor $FLAVOUR)" "Status (flavour $FLAVOUR)")"
  docker compose --profile "$FLAVOUR" ps --format "table {{.Service}}\t{{.State}}\t{{.Status}}" 2>/dev/null || true
  n=$( [ -f logs/alerts.jsonl ] && wc -l < logs/alerts.jsonl || echo 0)
  echo
  echo "$(t "Detecciones registradas: $n" "Detections recorded: $n")"
  [ "$n" -gt 0 ] && echo "$(t 'Última:' 'Last:') $(tail -n 1 logs/alerts.jsonl)"
  echo "$(t 'Panel: ./draugr.sh panel' 'Panel: ./draugr.sh panel')"
}

case "$acc" in
  setup)  setup ;;
  check)  check ;;
  up)
    need_flavour
    check || { echo "$(t 'No arranco hasta que se resuelvan los problemas de arriba.' 'Not starting until the problems above are fixed.')"; exit 1; }
    if [ "$(id -u)" = 0 ]; then deploy/fw.sh; fi
    other=$([ "$FLAVOUR" = eth ] && echo shop || echo eth)
    docker compose --profile "$other" stop "$other" 2>/dev/null || true
    mkdir -p logs
    docker compose --profile "$FLAVOUR" up -d --build
    sleep 3; status; echo; panel_help ;;
  down)   need_flavour; docker compose --profile "$FLAVOUR" down ;;
  status) status ;;
  panel)  panel_help ;;
  alerts) mkdir -p logs; touch logs/alerts.jsonl; echo "$(t 'Esperando detecciones (Ctrl+C para salir)...' 'Waiting for detections (Ctrl+C to leave)...')"; exec tail -n 20 -F logs/alerts.jsonl ;;
  *) sed -n 2,11p "$0" | sed 's/^# \{0,1\}//' ;;
esac
