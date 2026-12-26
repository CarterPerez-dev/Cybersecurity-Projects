# ©AngelaMos | 2026
# redis.prod.dockerfile
#
# Production Redis with its configuration built in, so that the
# stack can also be deployed to a Docker host that has no copy
# of this directory. Connects to compose.yml,
# infra/redis/redis.conf

FROM redis:8-alpine

COPY infra/redis/redis.conf /usr/local/etc/redis/redis.conf
