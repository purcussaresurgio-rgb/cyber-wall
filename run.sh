#!/usr/bin/env bash
# Start the server, and optionally open the wall display in kiosk mode.
cd "$(dirname "$0")"
python3 app.py &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 3
if [ "$1" = "--kiosk" ] && command -v chromium >/dev/null; then
  chromium --kiosk --noerrdialogs --disable-infobars http://localhost:5000
else
  echo "Open http://localhost:5000 (use --kiosk for full-screen wall mode)"
  wait $SERVER
fi
