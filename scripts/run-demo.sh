#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
AGENT_PORT="${AGENT_PORT:-8081}"
GATEWAY_PORT="${GATEWAY_PORT:-8080}"

echo "==> build"
mvn -q -DskipTests package

echo "==> start agent-service on :$AGENT_PORT"
nohup "$JAVA_BIN" -jar agent-service/target/agent-service-1.0.0.jar \
  --server.port="$AGENT_PORT" > /tmp/injectguard-agent.log 2>&1 &
echo $! > /tmp/injectguard-agent.pid

echo "==> start gateway on :$GATEWAY_PORT"
AGENT_SERVICE_URI="http://127.0.0.1:$AGENT_PORT" \
  nohup "$JAVA_BIN" -jar gateway/target/gateway-1.0.0.jar \
  --server.port="$GATEWAY_PORT" > /tmp/injectguard-gateway.log 2>&1 &
echo $! > /tmp/injectguard-gateway.pid

for _ in $(seq 1 60); do
  if curl -sf "http://127.0.0.1:$GATEWAY_PORT/actuator/health" >/dev/null; then
    break
  fi
  sleep 1
done

cat <<EOF
agent-service : http://127.0.0.1:$AGENT_PORT
gateway       : http://127.0.0.1:$GATEWAY_PORT
frontend      : cd web-react && npm install && npm run dev

logs: /tmp/injectguard-agent.log /tmp/injectguard-gateway.log
stop: kill \$(cat /tmp/injectguard-agent.pid) \$(cat /tmp/injectguard-gateway.pid)
EOF
