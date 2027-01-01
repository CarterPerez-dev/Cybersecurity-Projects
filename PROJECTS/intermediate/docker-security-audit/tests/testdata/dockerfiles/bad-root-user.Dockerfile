FROM ubuntu:22.04

RUN apt-get update && \
    apt-get install -y nginx curl && \
    rm -rf /var/lib/apt/lists/*

# Not checked by docksec: sudo is installed, but no RUN uses it
RUN apt-get update && apt-get install -y sudo

RUN mkdir -p /app/data && \
    echo "config" > /app/config.txt

COPY app.sh /app/
RUN chmod +x /app/app.sh

WORKDIR /app

EXPOSE 8080

# No USER, so this runs as root, and no HEALTHCHECK
CMD ["/app/app.sh"]
