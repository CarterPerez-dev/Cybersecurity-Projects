# ©AngelaMos | 2026
# vite.dev.dockerfile
#
# Development Dockerfile for the Vite frontend with hot
# reload
#
# Based on node:26-alpine with a pinned pnpm. Copies
# package.json, runs pnpm install, copies the frontend
# source, and starts the Vite dev server on port 5173.
# Source code is bind-mounted from the host in
# dev.compose.yml for HMR, so startup installs again to
# match the mounted package.json. pnpm gets a store of its
# own, because it would otherwise put one into the mounted
# source folder. Connects to dev.compose.yml

FROM node:26-alpine

RUN npm install -g pnpm@10.29.1

ENV CI=true \
    npm_config_store_dir=/pnpm-store

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/pnpm-workspace.yaml* ./
RUN pnpm install

COPY frontend/ .

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
