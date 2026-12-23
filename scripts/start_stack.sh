#!/bin/bash

# Ensure we run from the repository root so Python finds the `aogi` package
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$REPO_ROOT" || exit 1
export PYTHONPATH="$REPO_ROOT:$PYTHONPATH"

# Listen only on this machine by default, so nothing else on the network can
# reach the hub or dashboard. The Docker image sets AOGI_BIND_HOST=0.0.0.0
# inside the container; docker-compose.yml then publishes the ports on the
# host's 127.0.0.1 only.
BIND_HOST="${AOGI_BIND_HOST:-127.0.0.1}"

# Start the Governance Hub in the background
echo "🚀 Starting Governance Hub..."
uvicorn aogi.ecosystem_hub:app --host "$BIND_HOST" --port 8000 &

# Wait for the Hub using a more universal check
echo "⏳ Waiting for Hub to start on port 8000..."
MAX_RETRIES=30
COUNT=0
while ! python3 -c "import socket; s = socket.socket(); s.connect(('127.0.0.1', 8000))" >/dev/null 2>&1; do
    if [ $COUNT -ge $MAX_RETRIES ]; then
        echo "❌ Hub failed to start. Check terminal output above."
        exit 1
    fi
    sleep 1
    COUNT=$((COUNT+1))
done

echo "✅ Hub is READY!"

# Start the Dashboard
echo "📊 Starting Dashboard..."
streamlit run aogi/dashboard.py --server.address "$BIND_HOST"
