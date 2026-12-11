#!/bin/sh
# Blocks every connection the honeypot's network (10.91.0.0/24) starts: to the internet (DOCKER-USER) and to the host (INPUT).
# Replies to inbound connections still pass. Idempotent; draugr.sh runs it before starting, and deploy/draugr-fw.service at boot. Covers both flavours.
NET=10.91.0.0/24
iptables -C DOCKER-USER -s $NET -m conntrack --ctstate NEW -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -s $NET -m conntrack --ctstate NEW -j DROP
iptables -C INPUT -s $NET -m conntrack --ctstate NEW -j DROP 2>/dev/null || iptables -I INPUT 1 -s $NET -m conntrack --ctstate NEW -j DROP
