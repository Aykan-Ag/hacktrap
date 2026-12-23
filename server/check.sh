#!/usr/bin/env bash
# Checks the promises of this project on the running server. Usage: sudo ./server/check.sh
bad=0
check() { if eval "$2" &>/dev/null; then echo "  ok    $1"; else echo "  FAIL  $1"; bad=1; fi; }
echo "Traps"
check "Linux trap is running"                 "systemctl is-active cowrie"
check "Linux trap listens on 2222"            "ss -ltn | grep ':2222 '"
check "AI trap answers like Ollama"           "curl -sm 5 http://127.0.0.1:11434/ | grep 'Ollama is running'"
echo "Safety"
check "Firewall is loaded"                    "nft list table inet hacktrap"
check "No real SSH login exists"              "! ss -ltnH 'sport = :22' | grep . && ! systemctl is-active ssh.service"
for pair in cowrie:cowrie ai-trap:aitrap; do
  check "${pair%%:*} runs as its own user"     "[ \"\$(ps -o user= -p \$(systemctl show -p MainPID --value ${pair%%:*}))\" = ${pair##*:} ]"
done
for user in cowrie aitrap; do
  check "$user cannot open websites"          "! runuser -u $user -- curl -sm 6 https://example.com"
  check "$user cannot get the server's AWS identity" "! runuser -u $user -- curl -sm 6 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token"
done
echo "Space"
check "Less than 80 % of the disk is used"    "[ \$(df --output=pcent / | tail -1 | tr -dc 0-9) -lt 80 ]"
if [ -f /etc/systemd/system/hacktrap-stop.timer ]; then
  echo "Costs"
  check "The server switches itself off: $(systemctl show -p NextElapseUSecRealtime --value hacktrap-stop.timer)" \
    "systemctl show -p NextElapseUSecRealtime --value hacktrap-stop.timer | grep 20"
fi
exit $bad
