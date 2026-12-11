#!/bin/bash
# DraugrTector, Ethereum-node persona: Redis (hardened, loopback only) behind the logging relay, the fake node services,
# and the TLS front end (443: RPC over HTTPS; the trap host TRAP_HOST is aborted at the handshake for S3).
mkdir -p /registro
touch /registro/sondas.jsonl /registro/app.jsonl   # the batch detector chain expects the web app logs, even empty
cat > /srv/redis-honeypot.conf <<'EOF'
bind 127.0.0.1
port 6380
protected-mode no
daemonize yes
logfile /registro/redis.log
loglevel verbose
save ""
appendonly no
rename-command CONFIG ""
rename-command MODULE ""
rename-command DEBUG ""
rename-command SLAVEOF ""
rename-command REPLICAOF ""
rename-command MIGRATE ""
rename-command SAVE ""
rename-command BGSAVE ""
rename-command BGREWRITEAOF ""
rename-command SHUTDOWN ""
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command EVAL ""
rename-command EVALSHA ""
rename-command EVAL_RO ""
rename-command EVALSHA_RO ""
rename-command SCRIPT ""
rename-command FUNCTION ""
rename-command FCALL ""
rename-command FCALL_RO ""
EOF
redis-server /srv/redis-honeypot.conf
python3 /srv/servicios/rele_redis.py &
( for i in $(seq 50); do redis-cli -p 6380 ping >/dev/null 2>&1 && break; sleep 0.2; done
  python3 /srv/servicios/semilla_eth.py | redis-cli -p 6380 --pipe > /registro/semilla_redis.log 2>&1 ) &
python3 /srv/servicios/eth_servicios.py &
exec /srv/frente
