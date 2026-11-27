# syntax=docker/dockerfile:1.7
# VAmPI (Python/Flask-connexion vulnerable API) built from a pinned commit, so the baked
# SOURCE (for Semgrep) matches the running app's file/line locators. Lab-only at runtime.
FROM python:3.11-alpine
WORKDIR /vampi
# VAmPI pinned to commit f16052d (no release tags); sha256 of the GitHub commit archive.
ADD --checksum=sha256:5380f830794433c3d1b84b0289521334309ee2c295f8b602c236e4b46e3556ec \
    https://github.com/erev0s/VAmPI/archive/f16052dce83f05847133ec98f01c5193a41de7d8.tar.gz \
    /tmp/vampi.tar.gz
RUN tar -xzf /tmp/vampi.tar.gz -C /vampi --strip-components=1 && rm /tmp/vampi.tar.gz
RUN apk add --no-cache g++ && pip install --no-cache-dir -r requirements.txt
ENV vulnerable=1 tokentimetolive=60
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 5000
ENTRYPOINT ["/entrypoint.sh"]
