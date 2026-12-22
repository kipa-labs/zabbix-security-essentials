#!/usr/bin/env bash
# Kipa Labs K-57 (free tier) - proves the 2 detections against a DISPOSABLE test host.
# Each detection is proven in three steps: normal -> real mutation -> back to normal.
# Idempotent: it undoes everything it creates. Exit 0 = all passed, 1 = something failed.
#
# Usage: K57_HOST=127.0.0.1 K57_PORT=10150 K57_CT=<test-container> ./verify_k57_linux_free.sh
#   K57_CT  = name of the disposable container/VM where the mutation is applied (podman/docker exec)
#   NEVER point this at a production host: it writes fake failures to the auth log and
#   spawns a shell process. On a production host that is an incident, not a test.
set -uo pipefail
HOST="${K57_HOST:-127.0.0.1}"; PORT="${K57_PORT:-10150}"; CT="${K57_CT:-k57vm}"
RUNTIME="${K57_RUNTIME:-podman --cgroup-manager=cgroupfs --events-backend=file}"
FAILED=0

g(){ zabbix_get -s "$HOST" -p "$PORT" -k "$1" 2>&1 | tail -n1; }
x(){ $RUNTIME exec "$CT" bash -c "$1" >/dev/null 2>&1; }
check(){ # label, item key, expected normal, minimum alert value, mutation, undo
  local nome="$1" key="$2" base="$3" minimo="$4" mut="$5" undo="$6" v0 v1 v2
  v0=$(g "$key")
  x "$mut"; sleep "${K57_SETTLE:-2}"; v1=$(g "$key")
  x "$undo"; sleep "${K57_SETTLE:-2}"; v2=$(g "$key")
  if [[ "$v0" == "$base" && "$v1" =~ ^[0-9]+$ && "$v1" -ge "$minimo" && "$v2" == "$base" ]]; then
    printf 'PASS  %-38s normal=%s alert=%s normal=%s\n' "$nome" "$v0" "$v1" "$v2"
  else
    printf 'FAIL  %-38s normal=%s alert=%s normal=%s (expected %s / >=%s / %s)\n' \
      "$nome" "$v0" "$v1" "$v2" "$base" "$minimo" "$base"
    FAILED=$((FAILED+1))
  fi
}

if ! zabbix_get -s "$HOST" -p "$PORT" -k agent.version >/dev/null 2>&1; then
  echo "FAIL  Zabbix agent is not answering on $HOST:$PORT"; exit 1
fi
echo "Agent: $(g agent.version)  |  test host: $CT"

check "01 SSH brute force" k57.linux.ssh.bruteforce 0 10 \
  'for i in $(seq 1 14); do echo "Dec 22 10:00:0$((i%9)) vm sshd[1$i]: Failed password for invalid user admin from 203.0.113.77 port 5$i ssh2" >> /var/log/auth.log; done' \
  ': > /var/log/auth.log'

check "02 Active reverse shell" k57.linux.revshell 0 1 \
  'printf "%s\\n" "sleep 90 | sh -i" > /tmp/k57rs.sh; setsid nohup bash /tmp/k57rs.sh >/dev/null 2>&1 &' \
  'for p in $(pgrep -x sh) $(pgrep -x sleep) $(pgrep -x bash | grep -v $$); do kill -9 $p 2>/dev/null; done; rm -f /tmp/k57rs.sh'

echo
if [[ "$FAILED" -eq 0 ]]; then echo "RESULT: 2/2 detections proven (normal -> alert -> normal)."; exit 0; fi
echo "RESULT: $FAILED detection(s) NOT proven."; exit 1
