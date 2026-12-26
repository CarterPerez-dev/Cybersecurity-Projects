# =============================================================================
# ©AngelaMos | 2026
# vite.dev.dockerfile
# =============================================================================
# Development Dockerfile for Vite/React frontend
# Features: pnpm, HMR support, polling for Docker file watching
# =============================================================================
# syntax=docker/dockerfile:1

FROM node:26-slim

RUN npm install -g pnpm@10.29.1

# Without a store of its own, pnpm would put one into /app, the source folder
ENV CI=true \
    npm_config_store_dir=/pnpm-store

WORKDIR /app

COPY package.json pnpm-lock.yaml* .npmrc* ./

RUN --mount=type=cache,target=/pnpm-store \
    pnpm install --frozen-lockfile

COPY . .

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
