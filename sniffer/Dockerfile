# Packet-capture sidecar (Wireshark-compatible .pcap). CAPTURE INFRASTRUCTURE, not a
# target and not an attacking tool: it only OBSERVES. Each instance shares one TARGET's
# network namespace (compose `network_mode: service:<target>`), so it sees every tool's
# traffic to that target (worker tools AND zap) and nothing else, and it inherits the
# target's sealed `lab`-only network (no egress, no ports).
#
# Same pinned base as the backend image (Debian bookworm). tcpdump has no checksummed
# release binary, so it comes from apt (Debian-signed), pinned by exact version like
# nmap/hydra. Least privilege: runs as a NON-ROOT user; only the tcpdump binary carries
# the single capability it needs (cap_net_raw, as a file capability) and compose drops
# every other capability from the container.
FROM python:3.12.7-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump=4.99.3-1 libcap2-bin=1:2.66-4+deb12u3+b1 \
 && setcap cap_net_raw=ep "$(command -v tcpdump)" \
 && apt-get purge -y libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sniffer \
 && mkdir -p /caps && chown sniffer /caps

COPY entrypoint.sh /entrypoint.sh
USER sniffer
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
