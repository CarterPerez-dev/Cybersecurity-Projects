# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine AS builder

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml frontend/.npmrc ./

RUN pnpm install --frozen-lockfile

COPY frontend/ .

RUN pnpm run build

FROM nginx:1.31-alpine

COPY --from=builder /app/dist /usr/share/nginx/html
COPY conf/nginx/prod.nginx /etc/nginx/nginx.conf
COPY conf/nginx/http.conf conf/nginx/proxy.conf conf/nginx/security.conf /etc/nginx/
COPY conf/nginx/trust-own-network.sh /docker-entrypoint.d/

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --quiet --tries=1 --spider http://127.0.0.1/healthz || exit 1

CMD ["nginx", "-g", "daemon off;"]
