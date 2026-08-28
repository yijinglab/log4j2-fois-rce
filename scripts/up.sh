#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose up -d --build
docker compose ps
echo
echo "health:   curl -s http://127.0.0.1:8081/health"
echo "ingest:   nc -vz 127.0.0.1 5514"
echo "logs:     docker compose logs -f gateway"
