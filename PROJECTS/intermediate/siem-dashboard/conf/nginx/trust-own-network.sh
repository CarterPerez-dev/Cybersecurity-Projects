#!/bin/sh
# ©AngelaMos | 2026
# trust-own-network.sh
#
# Makes nginx trust proxies on its own Docker networks, and no others
#
# A proxy or tunnel reaches nginx over the Docker network they share, while a
# direct visitor keeps their own address. Only the first may say who the client
# is. Trusting every private range would let anyone on the same LAN forge an
# address and escape the rate limits
#
# Connects to:
#   nginx.conf, nginx.prod.conf - include the trusted-proxies.conf it writes
#   dev.compose.yml, prod/vite.dockerfile - have the nginx image run it at start

set -eu

ip route show scope link |
    awk '{ print "set_real_ip_from " $1 ";" }' > /etc/nginx/trusted-proxies.conf
