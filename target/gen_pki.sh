#!/bin/bash
# Lab only: creates a private CA and a leaf certificate for the honeypot in target/pki/.
# In a real deployment use a certificate that clients trust (for example Let's Encrypt) for the same names.
# Usage: target/gen_pki.sh name1 [name2 ...]     (the trap host name must be one of them)
set -e
[ $# -ge 1 ] || { echo "usage: $0 name1 [name2 ...]"; exit 1; }
cd "$(dirname "$0")"; mkdir -p pki; cd pki
san=$(printf 'DNS:%s,' "$@"); san=${san%,}
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" > ext.cnf
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=DraugrTector lab CA" -keyout ca.key -out ca.crt
openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout hoja.key -out hoja.csr
openssl x509 -req -in hoja.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile ext.cnf -out hoja.crt
echo "written: target/pki/hoja.crt and hoja.key (CA: ca.crt)"
