# syntax=docker/dockerfile:1.7

# --- Stage 1: fetch pinned, checksum-verified Nuclei binary + templates ---------
# Bumping a version means updating the URL *and* its sha256 together.
FROM python:3.12.7-slim AS nuclei

# nuclei v3.11.1, linux/amd64 (sha256 from the official *_checksums.txt)
ADD --checksum=sha256:ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 \
    https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
    /tmp/nuclei.zip
# nuclei-templates v10.5.1 (sha256 of the GitHub tag archive)
ADD --checksum=sha256:30fe1cfaced4635f886e4a2673641bba86998dceec28e468274524e789aa56eb \
    https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.1.tar.gz \
    /tmp/templates.tar.gz
# sqlmap 1.10.11 (sha256 of the GitHub tag archive). Pure-Python CLI, no daemon;
# used only to confirm sqli candidates. Baked in so nothing is fetched at runtime.
ADD --checksum=sha256:22a8dbd1b18b2249302029a3ed259a92adecc9103cc2fa4908aac0d3743e8ad0 \
    https://github.com/sqlmapproject/sqlmap/archive/refs/tags/1.10.11.tar.gz \
    /tmp/sqlmap.tar.gz
# gobuster v3.8.2, linux/amd64 (sha256 of the official release tarball)
ADD --checksum=sha256:c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021 \
    https://github.com/OJ/gobuster/releases/download/v3.8.2/gobuster_Linux_x86_64.tar.gz \
    /tmp/gobuster.tar.gz
# Content-discovery wordlist: SecLists Discovery/Web-Content/common.txt (4751 entries),
# pinned to an immutable commit so the raw file is reproducible and checksum-verified.
ADD --checksum=sha256:47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a \
    https://raw.githubusercontent.com/danielmiessler/SecLists/a9679c2d7018af36f03ad26b52a8618e2f8057c3/Discovery/Web-Content/common.txt \
    /opt/wordlists/common.txt
# Juice Shop SOURCE, pinned to the SAME tag as the running container (v17.1.1), for
# white-box analysis. Checksum-verified; extracted to a read-only path at runtime.
ADD --checksum=sha256:9e8462174e2afc12546d781863037a4842d6168d6ee30d46eaa0cf11095da930 \
    https://github.com/juice-shop/juice-shop/archive/refs/tags/v17.1.1.tar.gz \
    /tmp/juice-shop-src.tar.gz
# VAmPI SOURCE, pinned to the SAME commit as the running vampi service, for white-box.
ADD --checksum=sha256:5380f830794433c3d1b84b0289521334309ee2c295f8b602c236e4b46e3556ec \
    https://github.com/erev0s/VAmPI/archive/f16052dce83f05847133ec98f01c5193a41de7d8.tar.gz \
    /tmp/vampi-src.tar.gz
# NodeGoat SOURCE (held-out target), pinned to the SAME commit as the running nodegoat service.
ADD --checksum=sha256:f9455e6c5c57471fcc213959f523d640d9454337cbdf870c731f1b588a19b5c3 \
    https://github.com/OWASP/NodeGoat/archive/c5cb68a7084e4ae7dcc60e6a98768720a81841e8.tar.gz \
    /tmp/nodegoat-src.tar.gz
# Breakable Flask SOURCE (held-out target), pinned to the SAME commit as the running service.
ADD --checksum=sha256:713dcac54b0fdd987db097437e57e7171b42345903f1628b819097035388125f \
    https://github.com/stephenbradshaw/breakableflask/archive/553e8b2f51c14f259f565d5df478339c366a9172.tar.gz \
    /tmp/breakableflask-src.tar.gz

RUN python -m zipfile -e /tmp/nuclei.zip /tmp/nuclei \
 && chmod 0755 /tmp/nuclei/nuclei \
 && mkdir -p /opt/nuclei-templates \
 && tar -xzf /tmp/templates.tar.gz -C /opt/nuclei-templates --strip-components=1 \
 && mkdir -p /opt/sqlmap \
 && tar -xzf /tmp/sqlmap.tar.gz -C /opt/sqlmap --strip-components=1 \
 && mkdir -p /opt/gobuster \
 && tar -xzf /tmp/gobuster.tar.gz -C /opt/gobuster gobuster \
 && chmod 0755 /opt/gobuster/gobuster \
 && chmod 0644 /opt/wordlists/common.txt \
 && mkdir -p /opt/sources/juice-shop \
 && tar -xzf /tmp/juice-shop-src.tar.gz -C /opt/sources/juice-shop --strip-components=1 \
 && mkdir -p /opt/sources/vampi \
 && tar -xzf /tmp/vampi-src.tar.gz -C /opt/sources/vampi --strip-components=1 \
 && mkdir -p /opt/sources/nodegoat \
 && tar -xzf /tmp/nodegoat-src.tar.gz -C /opt/sources/nodegoat --strip-components=1 \
 && mkdir -p /opt/sources/breakableflask \
 && tar -xzf /tmp/breakableflask-src.tar.gz -C /opt/sources/breakableflask --strip-components=1

# --- Stage 2: app image -----------------------------------------------------------
FROM python:3.12.7-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    SQLMAP_PATH=/opt/sqlmap/sqlmap.py \
    GOBUSTER_WORDLIST=/opt/wordlists/common.txt \
    SEMGREP_BIN=/opt/semgrep-venv/bin/semgrep \
    SEMGREP_RULES_DIR=/srv/semgrep/rules

# nmap 7.93 + hydra 9.4 (pinned) from Debian bookworm. These ship no checksummed
# release binary, so they come from apt, which verifies Debian's package signatures.
# --no-install-recommends keeps them to the tools + their data files.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap=7.93+dfsg1-1 hydra=9.4-1 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=nuclei /tmp/nuclei/nuclei /usr/local/bin/nuclei
COPY --from=nuclei /opt/nuclei-templates /opt/nuclei-templates
COPY --from=nuclei /opt/sqlmap /opt/sqlmap
COPY --from=nuclei /opt/gobuster/gobuster /usr/local/bin/gobuster
COPY --from=nuclei /opt/wordlists /opt/wordlists
COPY --from=nuclei /opt/sources /opt/sources

# Semgrep (white-box static analysis), pinned, in an ISOLATED venv so its large
# transitive dependency tree can't disturb the app's pinned stack. Invoked as a
# subprocess (SEMGREP_BIN). Rules are baked in-repo (SEMGREP_RULES_DIR), so it runs
# fully offline — no registry fetch. SEMGREP_* env vars below keep it from phoning home.
ENV SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_SEND_METRICS=off \
    BANDIT_BIN=/opt/bandit-venv/bin/bandit
RUN python -m venv /opt/semgrep-venv \
 && /opt/semgrep-venv/bin/pip install --no-cache-dir semgrep==1.186.0
# Bandit (Python white-box SAST), pinned, in its own isolated venv like Semgrep.
RUN python -m venv /opt/bandit-venv \
 && /opt/bandit-venv/bin/pip install --no-cache-dir bandit==1.9.4

WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

RUN useradd --create-home appuser
USER appuser

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
