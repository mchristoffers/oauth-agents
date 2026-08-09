#!/bin/sh
# Started by the nginx entrypoint before nginx itself takes over as PID 1.
# The loop is the whole supervision story: if the auth service ever dies, it
# comes back, instead of leaving nginx up and every request 500ing.
(
  while true; do
    python3 -u /app/app.py
    echo "auth service exited ($?), restarting" >&2
    sleep 1
  done
) &
