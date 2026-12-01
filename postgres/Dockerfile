# Obtain a newer gosu binary
FROM alpine:3.23 AS gosu-source

RUN apk add --no-cache gosu

# Keep the official PostgreSQL image
FROM postgres:16-alpine

# Replace the bundled gosu binary
COPY --from=gosu-source /usr/bin/gosu /usr/local/bin/gosu

# Verify the replacement
RUN gosu --version
