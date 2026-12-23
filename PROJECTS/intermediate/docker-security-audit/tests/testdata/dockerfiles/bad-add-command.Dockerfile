FROM node:18

# Accepts whatever the URL returns, without a checksum
ADD https://example.com/config.tar.gz /app/

# A plain file, so COPY would do
ADD package.json /app/

# Not a mistake: ADD unpacks a local archive, which COPY cannot do
ADD ./local-files.tar.gz /app/

WORKDIR /app

RUN npm install -g yarn
RUN npm install

EXPOSE 3000 9229 9230

# No USER and no HEALTHCHECK
CMD ["node", "server.js"]
