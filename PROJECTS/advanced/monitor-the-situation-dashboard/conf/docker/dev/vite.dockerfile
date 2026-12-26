# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine

RUN npm install -g pnpm@10.29.1

WORKDIR /app

# Without a store of its own, pnpm would put one into /app, the source folder
ENV NODE_ENV=development \
    CI=true \
    npm_config_store_dir=/pnpm-store

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
