# ©AngelaMos | 2026
# redis.dockerfile

FROM redis:8-alpine

COPY infra/redis/redis.conf /usr/local/etc/redis/redis.conf

CMD ["redis-server", "/usr/local/etc/redis/redis.conf"]
