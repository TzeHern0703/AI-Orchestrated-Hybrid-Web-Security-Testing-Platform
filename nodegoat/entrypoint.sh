#!/bin/sh
# Wait for NodeGoat's lab-only MongoDB, reseed its demo data (fresh on every start, like
# the upstream compose), then run the app in the foreground.
set -eu
host="${MONGO_HOST:-nodegoat-mongo}"
until nc -z -w 2 "$host" 27017; do echo "waiting for $host:27017"; sleep 2; done
node artifacts/db-reset.js
exec node server.js
