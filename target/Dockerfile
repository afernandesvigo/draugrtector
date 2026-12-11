# Stage 1: build the Go TLS front end from source
FROM golang:1.22-bookworm AS front
WORKDIR /src
COPY front/ .
RUN CGO_ENABLED=0 go build -o /frente .

# Stage 2: the honeypot
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server vsftpd redis-server mariadb-server exim4-daemon-light python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash admin && echo 'admin:admin123' | chpasswd \
 && sed -i 's/^#\?anonymous_enable=.*/anonymous_enable=YES/; s/^listen=.*/listen=YES/; s/^listen_ipv6=.*/listen_ipv6=NO/' /etc/vsftpd.conf \
 && echo "xferlog_enable=YES" >> /etc/vsftpd.conf && echo "vsftpd_log_file=/registro/vsftpd.log" >> /etc/vsftpd.conf \
 && echo "log_ftp_protocol=YES" >> /etc/vsftpd.conf && echo "dual_log_enable=YES" >> /etc/vsftpd.conf \
 && sed -i "s/dc_local_interfaces=.*/dc_local_interfaces=''/" /etc/exim4/update-exim4.conf.conf && update-exim4.conf \
 && sed -i 's/^bind-address.*/bind-address = 0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf
COPY --from=front /frente /srv/frente
COPY app/app.py app/app_en.py /srv/app/
COPY services/banners.py services/rele_redis.py services/semilla_redis.py /srv/servicios/
COPY pki/hoja.crt pki/hoja.key /pki/   # generate these yourself, see README
COPY arranque.sh /arranque.sh
RUN chmod +x /arranque.sh /srv/frente
# v12: exim registra el EHLO de toda conexion, aunque no mande correo (nombre de host del cliente)
RUN echo "MAIN_LOG_SELECTOR = +smtp_connection +smtp_no_mail +incoming_port" >> /etc/exim4/exim4.conf.localmacros && update-exim4.conf
EXPOSE 21 22 23 25 80 443 2375 3306 5900 6379 9200 11211
CMD ["/arranque.sh"]
