# The latest tag can be a different image tomorrow
FROM alpine:latest

# Not checked by docksec: a Docker CLI in an image usually means that the
# container gets the Docker socket or runs privileged
RUN apk add --no-cache curl bash docker-cli

WORKDIR /app

COPY entrypoint.sh /app/

# Not checked by docksec: every user can change the entrypoint
RUN chmod 777 /app/entrypoint.sh

EXPOSE 9000

# No USER and no HEALTHCHECK
CMD ["/app/entrypoint.sh"]
