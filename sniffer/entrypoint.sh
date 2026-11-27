#!/bin/sh
# Continuous ring-buffer capture of the TARGET's interface (this container shares the
# target's network namespace, so eth0 IS the target's `lab` interface).
#   - files: $CAPTURE_DIR/<target>/cap-<start-epoch>.pcap0..N (classic pcap, -U flushed
#     per packet so the backend can read a capture that is still being written)
#   - bounded: -C MB per file x -W files (a ring); older runs pruned by age at start
# The backend slices these to a scan's time window (GET /scans/{id}/pcap).
set -eu
: "${CAPTURE_TARGET:?CAPTURE_TARGET must name the target this sidecar captures}"
dir="${CAPTURE_DIR:-/caps}/${CAPTURE_TARGET}"
mkdir -p "$dir"
find "$dir" -name 'cap-*' -type f -mmin "+${CAPTURE_RETENTION_MIN:-1440}" -delete
exec tcpdump -i "${CAPTURE_IFACE:-eth0}" -p -n -s 0 -U \
  -C "${CAPTURE_FILE_MB:-100}" -W "${CAPTURE_FILES:-10}" \
  -w "$dir/cap-$(date +%s).pcap"
