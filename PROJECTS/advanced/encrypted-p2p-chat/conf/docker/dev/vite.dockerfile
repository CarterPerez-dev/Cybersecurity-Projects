# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine

RUN npm install -g pnpm@10.29.1

ENV CI=true

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/.npmrc* ./

RUN pnpm install --frozen-lockfile

COPY frontend/ .

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
