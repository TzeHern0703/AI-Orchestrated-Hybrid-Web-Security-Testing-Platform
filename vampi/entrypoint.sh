#!/bin/sh
# Start VAmPI (vulnerable mode) and populate its DB (tables + default users) so the
# vulnerable endpoints (e.g. the SQLi user lookup) are exercisable.
python app.py &
pid=$!
for i in $(seq 1 30); do
  if wget -qO- "http://127.0.0.1:5000/createdb" >/dev/null 2>&1; then echo "VAmPI DB populated"; break; fi
  sleep 1
done
wait "$pid"
