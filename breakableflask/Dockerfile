# syntax=docker/dockerfile:1.7
# Breakable Flask (stephenbradshaw/breakableflask) built from a pinned commit, so the baked
# SOURCE (for Semgrep/Bandit, at /opt/sources/breakableflask in the backend image) matches the
# running app's file/line locators. A fresh HELD-OUT target with a CLASSIC, tool-detectable
# SQLi (+ OS command injection, eval() RCE, XXE, SSTI, JWT bypass). MIT-licensed (COPYRIGHT.txt
# travels inside the fetched archive). Sealed like every lab target: `lab` only at runtime.
FROM python:3.12-slim
WORKDIR /app
# Pinned to commit 553e8b2f (no release tags); sha256 of the GitHub commit archive.
ADD --checksum=sha256:713dcac54b0fdd987db097437e57e7171b42345903f1628b819097035388125f \
    https://github.com/stephenbradshaw/breakableflask/archive/553e8b2f51c14f259f565d5df478339c366a9172.tar.gz \
    /tmp/bf.tar.gz
RUN tar -xzf /tmp/bf.tar.gz -C /app --strip-components=1 && rm /tmp/bf.tar.gz
# Pinned deps: upstream requirements.txt is unpinned AND omits PyJWT (main.py imports `jwt`).
RUN pip install --no-cache-dir \
      Flask==3.1.0 Werkzeug==3.1.3 Jinja2==3.1.4 MarkupSafe==3.0.2 blinker==1.9.0 \
      itsdangerous==2.2.0 click==8.1.7 lxml==5.3.0 pycryptodome==3.21.0 PyJWT==2.10.1
EXPOSE 4000
# Must run via `python main.py` (the DB setup + the `cursor` global live under __main__);
# `flask run` would leave /listservices without a cursor. SQLite :memory:, rebuilt per start.
# Bind 0.0.0.0 so other lab containers (worker tools, zap) can reach it; still no `ports:`.
CMD ["python", "main.py", "--address", "0.0.0.0", "--port", "4000"]
