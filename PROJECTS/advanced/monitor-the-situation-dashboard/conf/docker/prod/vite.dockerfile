# ©AngelaMos | 2026
# vite.dockerfile

FROM node:26-alpine AS build

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/.npmrc* ./

RUN pnpm install --frozen-lockfile

COPY frontend/ .

RUN pnpm build

FROM nginx:1.29-alpine

COPY conf/nginx/nginx.prod.conf /etc/nginx/nginx.conf
COPY conf/nginx/security-headers.conf /etc/nginx/security-headers.conf
COPY conf/nginx/prod.nginx /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
