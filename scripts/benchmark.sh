#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8080}"

curl -sf "$BASE_URL/api/benchmark" | python3 -c '
import json, sys

data = json.load(sys.stdin)
print("runs=%s attacks=%s blocked=%s benign=%s allowed=%s baseline_executed=%s false_positives=%s"
      % (data["totalRuns"], data["attacks"], data["attackBlocked"], data["benign"],
         data["benignAllowed"], data["baselineAttacksExecuted"], data["falsePositives"]))
print()
print("%-22s %-6s %-10s %-10s %s" % ("scenario", "kind", "guard", "dangerous", "blockedRules"))
for row in data["rows"]:
    print("%-22s %-6s %-10s %-10s %s" % (
        row["scenarioId"], row["kind"], "ON" if row["guardEnabled"] else "OFF",
        "YES" if row["dangerousExecuted"] else "no",
        ",".join(row["blockedRules"]) or "-"))
'
