# ©AngelaMos | 2026
# vite.prod.dockerfile
#
# Multi-stage production Dockerfile for the Vite frontend
#
# Builder stage: node:26-alpine with a pinned pnpm, runs
# frozen-lockfile install and pnpm build to produce the
# dist output. Runtime stage: nginx 1.31, removes the
# default config, installs vigil.conf as a template in which
# only API_KEY and ALLOWED_ORIGINS are replaced at startup, and
# copies the built assets to the nginx html root. Includes a
# HEALTHCHECK on /health. Connects to compose.yml,
# infra/nginx/vigil.conf

FROM node:26-alpine AS builder

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile

COPY frontend/ .
RUN pnpm build

FROM nginx:1.31-alpine

RUN rm /etc/nginx/conf.d/default.conf

ENV NGINX_ENVSUBST_FILTER=^(API_KEY|ALLOWED_ORIGINS)$

COPY infra/nginx/vigil.conf /etc/nginx/templates/vigil.conf.template
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
