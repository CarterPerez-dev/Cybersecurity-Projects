# ©AngelaMos | 2026
# vite.dockerfile
# syntax=docker/dockerfile:1

FROM node:26-slim

RUN npm install -g pnpm@10.29.1

# Without a store of its own, pnpm would put one into /app, the source folder
ENV CI=true \
    npm_config_store_dir=/pnpm-store

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml ./

RUN --mount=type=cache,target=/pnpm-store \
    pnpm install --frozen-lockfile

COPY frontend/ .

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
