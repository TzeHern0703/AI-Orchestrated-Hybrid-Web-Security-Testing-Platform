# syntax=docker/dockerfile:1.7

# Instrumented Juice Shop (bridge C). The SAME pinned v17.1.1 as the running juiceshop
# target and the Semgrep source, BUILT FROM SOURCE so coverage paths line up with
# white-box findings. node:20-bookworm (buildpack-deps base) has the compilers the native
# modules (sqlite3, libxmljs) need. npm runs only at BUILD time; at runtime the container
# is on the internal `lab` network with no egress. Run under an in-process coverage harness.
FROM node:20-bookworm AS build

WORKDIR /juice-shop
# Juice Shop v17.1.1 source (sha256 of the GitHub tag archive) — same pin as backend/.
ADD --checksum=sha256:9e8462174e2afc12546d781863037a4842d6168d6ee30d46eaa0cf11095da930 \
    https://github.com/juice-shop/juice-shop/archive/refs/tags/v17.1.1.tar.gz \
    /tmp/juice-shop-src.tar.gz
RUN tar -xzf /tmp/juice-shop-src.tar.gz -C /juice-shop --strip-components=1 \
 && rm /tmp/juice-shop-src.tar.gz

# Mirror Juice Shop's own build: global tsc/ts-node, then `npm install` whose postinstall
# installs the frontend, builds it (ng build) and compiles the server (tsc) into build/.
RUN npm install -g typescript ts-node
RUN npm install --omit=dev --unsafe-perm

COPY cov-preload.js /cov/cov-preload.js

EXPOSE 3000 9300
# Start the real app (build/app.js) with the coverage harness preloaded.
CMD ["node", "-r", "/cov/cov-preload.js", "build/app.js"]
