# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine AS build

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/.npmrc* ./

RUN pnpm install --frozen-lockfile

COPY frontend/ .

RUN pnpm build

FROM nginx:1.31-alpine

COPY conf/nginx/nginx.prod.conf /etc/nginx/nginx.conf
COPY conf/nginx/proxy.conf conf/nginx/security.conf /etc/nginx/
COPY conf/nginx/trust-own-network.sh /docker-entrypoint.d/
COPY conf/nginx/prod.nginx /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
