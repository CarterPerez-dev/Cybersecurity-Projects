# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine

RUN npm install -g pnpm@10.29.1

WORKDIR /app

ENV NODE_ENV=development \
    CI=true

EXPOSE 5173

CMD ["sh", "-c", "pnpm install && exec pnpm dev --host 0.0.0.0"]
