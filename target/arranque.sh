#!/bin/bash
# Arranca todos los servicios del objetivo. Credenciales debiles a proposito (lab aislado).
mkdir -p /registro /run/sshd /var/run/vsftpd/empty
# Deployment: replace the lab names with yours (TRAP_HOST and HONEYPOT_DOMAIN come from docker-compose.yml)
if [ -n "$TRAP_HOST" ]; then sed -i "s/backoffice\.lab-objetivo\.test/$TRAP_HOST/g" /srv/app/app*.py /srv/servicios/semilla_redis.py; fi
if [ -n "$HONEYPOT_DOMAIN" ]; then sed -i "s/lab-objetivo\.test/$HONEYPOT_DOMAIN/g" /srv/app/app*.py /srv/servicios/semilla_redis.py; fi
service mariadb start >/dev/null 2>&1
mysql -e "CREATE DATABASE IF NOT EXISTS tienda; CREATE USER IF NOT EXISTS 'app'@'%' IDENTIFIED BY 'app123'; GRANT ALL ON tienda.* TO 'app'@'%';" 2>/dev/null
# v12: el redis REAL escucha en 127.0.0.1:6380; en 0.0.0.0:6379 un rele que registra y entrega igual (mas: >49 MiB a r B/s)
redis-server --bind 127.0.0.1 --port 6380 --protected-mode no --daemonize yes --logfile /registro/redis.log --loglevel verbose
python3 /srv/servicios/rele_redis.py &
( for i in $(seq 50); do redis-cli -p 6380 ping >/dev/null 2>&1 && break; sleep 0.2; done
  python3 /srv/servicios/semilla_redis.py | redis-cli -p 6380 --pipe > /registro/semilla_redis.log 2>&1 ) &
/usr/sbin/sshd -E /registro/sshd.log -o LogLevel=VERBOSE -o PasswordAuthentication=yes
vsftpd /etc/vsftpd.conf &
mkdir -p /registro/exim4 && chown Debian-exim:adm /registro/exim4 && rm -rf /var/log/exim4 && ln -s /registro/exim4 /var/log/exim4   # v12
service exim4 start >/dev/null 2>&1
python3 /srv/servicios/banners.py &
python3 /srv/app/app${LAB_IDIOMA:+_$LAB_IDIOMA}.py &
exec /srv/frente
