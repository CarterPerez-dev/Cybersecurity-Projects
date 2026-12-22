# ©AngelaMos | 2026
# vite.dev.dockerfile

FROM node:26-slim

RUN npm install -g pnpm@10.29.1

ENV CI=true

WORKDIR /app

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
