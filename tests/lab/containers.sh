#!/bin/sh
# The lab servers behind the captures in this directory, and how each was recorded.
# Needs Docker. Run, wait about a minute for the packages to install, then record:
#   python -m netpqc.discovery.capture NAME 127.0.0.1 --ssh-port PORT --source "..."
# Then write the "facts" by hand from the server itself, for example
#   docker exec lab-deb12 sshd -T | grep '^kexalgorithms'
#   openssl s_client -connect 127.0.0.1:22444 -tls1_3 -groups X25519MLKEM768
# Remove the servers afterwards: docker rm -f $(docker ps -aq --filter name=lab-)
set -eu

ssh_server() { # name image port
  docker run -d --name "$1" -p "$3:22" "$2" sh -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server \
     >/dev/null && ssh-keygen -A && mkdir -p /run/sshd && exec /usr/sbin/sshd -D -e'
}
ssh_server lab-deb12 debian:12 22212
ssh_server lab-ubu2204 ubuntu:22.04 22222
ssh_server lab-ubu2404 ubuntu:24.04 22224
ssh_server lab-deb13 debian:13 22213

CONF='server{listen 443 ssl;ssl_certificate /c.pem;ssl_certificate_key /k.pem;}'
docker run -d --name lab-nginx-bookworm -p 22443:443 nginx:stable-bookworm sh -c \
  "openssl req -x509 -newkey rsa:2048 -nodes -keyout /k.pem -out /c.pem -subj /CN=lab.example \
   -days 30 2>/dev/null && echo '$CONF' > /etc/nginx/conf.d/default.conf \
   && exec nginx -g 'daemon off;'"
docker run -d --name lab-nginx-alpine -p 22444:443 nginx:mainline-alpine sh -c \
  "apk add -q openssl >/dev/null && openssl req -x509 -newkey ec \
   -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /k.pem -out /c.pem -subj /CN=lab.example \
   -days 30 2>/dev/null && echo '$CONF' > /etc/nginx/conf.d/default.conf \
   && exec nginx -g 'daemon off;'"

# Cipher suite variants of the mainline nginx: one accepts only AES-256-GCM (enforced), one only
# AES-128-GCM (a compliant cipher is not available: needs a different server or release).
# Facts for these and the stock servers: nmap -p PORT --script ssl-enum-ciphers 127.0.0.1
aes_only() { # name port tls12-suite tls13-suite
  C="server{listen 443 ssl;ssl_certificate /c.pem;ssl_certificate_key /k.pem;ssl_ciphers $3;\
ssl_conf_command Ciphersuites $4;ssl_prefer_server_ciphers on;}"
  docker run -d --name "$1" -p "$2:443" nginx:mainline-alpine sh -c \
    "apk add -q openssl >/dev/null && openssl req -x509 -newkey ec \
     -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /k.pem -out /c.pem -subj /CN=lab.example \
     -days 30 2>/dev/null && echo '$C' > /etc/nginx/conf.d/default.conf \
     && exec nginx -g 'daemon off;'"
}
aes_only lab-nginx-aes256 22445 ECDHE-ECDSA-AES256-GCM-SHA384 TLS_AES_256_GCM_SHA384
aes_only lab-nginx-aes128 22446 ECDHE-ECDSA-AES128-GCM-SHA256 TLS_AES_128_GCM_SHA256
