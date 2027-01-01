#!/bin/sh
# ©AngelaMos | 2026
# trust-own-network.sh
#
# Lists the networks that may tell nginx the address of a visitor
#
# A proxy or tunnel reaches nginx over the Docker network they share, while a
# direct visitor keeps their own address. Only the first may say who the client
# is. Trusting every private range would let anyone on the same LAN forge an
# address and escape the rate limits
#
# Connects to:
#   http.conf - includes the file that this script writes
#   vite.dockerfile (prod), dev.compose.yml - put it where the nginx image runs it

set -eu

ip route show scope link |
    awk '{ print "set_real_ip_from " $1 ";" }' > /etc/nginx/trusted-proxies.conf
