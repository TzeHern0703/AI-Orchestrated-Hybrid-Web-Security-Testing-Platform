# syntax=docker/dockerfile:1.7
# OWASP NodeGoat: the HELD-OUT third target (Node.js/Express + MongoDB). It was added with
# the platform's code and rules FROZEN, to test whether results generalise beyond the two
# apps it was developed on. Built from a pinned commit (NodeGoat has no releases), the SAME
# commit whose source is baked into the backend for white-box analysis, so file/line
# locators match the running app. Sealed like every target: `lab` only, no ports.

FROM node:12.22.12-alpine AS build
ADD --checksum=sha256:f9455e6c5c57471fcc213959f523d640d9454337cbdf870c731f1b588a19b5c3 \
    https://github.com/OWASP/NodeGoat/archive/c5cb68a7084e4ae7dcc60e6a98768720a81841e8.tar.gz \
    /tmp/nodegoat.tar.gz
RUN mkdir -p /app && tar -xzf /tmp/nodegoat.tar.gz -C /app --strip-components=1
WORKDIR /app
# package-lock.json pins every dependency; npm only runs at build time (no runtime egress).
RUN npm ci --only=production --no-audit

FROM node:12.22.12-alpine
WORKDIR /home/node/app
COPY --from=build --chown=node:node /app .
COPY entrypoint.sh /entrypoint.sh
# production only drops a dev livereload <script>; the app's vulnerabilities are identical.
ENV NODE_ENV=production PORT=4000
USER node
EXPOSE 4000
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
