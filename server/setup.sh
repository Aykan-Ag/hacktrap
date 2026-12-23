#!/usr/bin/env bash
# Sets up both traps on a fresh Ubuntu 24.04 server. Safe to run again.
# infra/aws.yaml runs it on the first start. By hand: sudo ./server/setup.sh
# RESULTS_BUCKET, BACKUP_BUCKET, REGION: where to publish. IGNORE_IPS: my own addresses, not counted.
# LAST_DAY (like 2027-01-23): the server backs up and switches itself off on that day.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Please run with sudo."; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"

# The only SSH on this server is the trap. I get in through the AWS console (Session Manager),
# which needs no open port and no password on the server.
systemctl disable -q --now ssh.socket ssh.service 2>/dev/null || true

echo "== 1/6 Packages and swap"
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=300 update -q
apt-get -o DPkg::Lock::Timeout=300 install -yq python3-venv python3-dev python3-boto3 build-essential \
  libssl-dev libffi-dev nftables unattended-upgrades
if [ ! -f /swapfile ]; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "== 2/6 One user without login for each job"
for user in cowrie aitrap hackmap; do
  id "$user" &>/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
done
install -d -m 755 /opt/hacktrap /opt/cowrie
cp -r "$SRC/ai_trap" "$SRC/pipeline" /opt/hacktrap/
install -d -o cowrie -g hackmap -m 2750 /var/lib/cowrie
install -d -o aitrap -g hackmap -m 2750 /var/log/ai-trap
install -d -o hackmap -g hackmap -m 750 /var/lib/hacktrap

echo "== 3/6 Linux trap (Cowrie)"
[ -x /opt/cowrie/venv/bin/python ] || python3 -m venv /opt/cowrie/venv
/opt/cowrie/venv/bin/python -m pip install -q --upgrade pip
/opt/cowrie/venv/bin/python -m pip install -q --upgrade 'cowrie>=3.1,<4'
[ -f /var/lib/cowrie/etc/cowrie.cfg ] || (cd /var/lib/cowrie && runuser -u cowrie -- env HOME=/var/lib/cowrie /opt/cowrie/venv/bin/cowrie init)
install -o cowrie -g hackmap -m 640 "$SRC/server/cowrie.cfg" /var/lib/cowrie/etc/cowrie.cfg

echo "== 4/6 Services"
HARDEN='NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
UMask=0027'
cat > /etc/systemd/system/cowrie.service <<UNIT
[Unit]
Description=HackTrap Linux trap (Cowrie)
After=network-online.target nftables.service
Requires=nftables.service
[Service]
User=cowrie
Group=hackmap
WorkingDirectory=/var/lib/cowrie
Environment=HOME=/var/lib/cowrie COWRIE_STDOUT=yes PATH=/opt/cowrie/venv/bin:/usr/bin:/bin
ExecStart=/opt/cowrie/venv/bin/cowrie start
Restart=always
RestartSec=10
MemoryMax=450M
ReadWritePaths=/var/lib/cowrie
$HARDEN
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/ai-trap.service <<UNIT
[Unit]
Description=HackTrap AI trap (fixed answers, no model)
After=network-online.target nftables.service
Requires=nftables.service
[Service]
User=aitrap
Group=hackmap
ExecStart=/usr/bin/python3 -I /opt/hacktrap/ai_trap/ollama_trap.py
Restart=always
RestartSec=10
MemoryMax=200M
ReadWritePaths=/var/log/ai-trap
$HARDEN
[Install]
WantedBy=multi-user.target
UNIT

if [ ! -f /etc/hacktrap.env ]; then      # the secret salt is made once and stays here
  (umask 077; echo "HACKTRAP_SALT=$(openssl rand -hex 32)" > /etc/hacktrap.env)
fi
set_env() { [ -z "$2" ] || { sed -i "/^$1=/d" /etc/hacktrap.env; echo "$1=$2" >> /etc/hacktrap.env; }; }
set_env HACKTRAP_BUCKET "${RESULTS_BUCKET:-}"      # empty = keep what was set before
set_env HACKTRAP_BACKUP_BUCKET "${BACKUP_BUCKET:-}"
set_env AWS_DEFAULT_REGION "${REGION:-}"
set_env HACKTRAP_IGNORE "${IGNORE_IPS:-}"
for job in "hackmap:pipeline.run:reads the logs and publishes data.json" "hackmap-backup:pipeline.run --backup:saves a private copy"; do
IFS=: read -r name command text <<< "$job"
cat > "/etc/systemd/system/$name.service" <<UNIT
[Unit]
Description=HackTrap $text
[Service]
Type=oneshot
User=hackmap
Group=hackmap
WorkingDirectory=/opt/hacktrap
EnvironmentFile=/etc/hacktrap.env
ExecStart=/usr/bin/python3 -m $command
ReadWritePaths=/var/lib/hacktrap
$HARDEN
UNIT
done
cat > /etc/systemd/system/hackmap.timer <<'UNIT'
[Unit]
Description=Every two minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
UNIT
cat > /etc/systemd/system/hackmap-backup.timer <<'UNIT'
[Unit]
Description=Once a day
[Timer]
OnCalendar=*-*-* 03:10
Persistent=true
[Install]
WantedBy=timers.target
UNIT
if [ -n "${LAST_DAY:-}" ]; then
  cat > /usr/local/sbin/hacktrap-stop <<'STOP'
#!/bin/sh
# Last results, last backup (six tries), then off. On AWS "off" deletes the server, so it stops costing money.
systemctl start hackmap.service
for _ in 1 2 3 4 5 6; do systemctl start hackmap-backup.service && break; sleep 600; done
systemctl poweroff
STOP
  chmod 700 /usr/local/sbin/hacktrap-stop
  cat > /etc/systemd/system/hacktrap-stop.service <<'UNIT'
[Unit]
Description=HackTrap last backup, then switch off
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/hacktrap-stop
UNIT
  cat > /etc/systemd/system/hacktrap-stop.timer <<UNIT
[Unit]
Description=HackTrap last day
[Timer]
OnCalendar=$LAST_DAY 12:00:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
UNIT
fi
cat > /etc/cron.hourly/hacktrap-cleanup <<'CRON'
#!/bin/sh
# Files from attackers are deleted unopened. Their fingerprint stays in the log.
find /var/lib/cowrie/var/lib/cowrie/downloads -type f -mmin +60 -delete 2>/dev/null
find /var/lib/cowrie/var/log/cowrie -name 'cowrie.log.*' -mtime +3 -delete 2>/dev/null
exit 0
CRON
chmod 755 /etc/cron.hourly/hacktrap-cleanup

if [ ! -f /var/lib/hacktrap/geo.csv.gz ] && [ -z "${SKIP_GEO:-}" ]; then   # country list by DB-IP.com, CC BY 4.0
  geo=/var/lib/hacktrap/geo.csv.gz               # on the 1st of a month the new list may be missing, so try the old one
  if curl -fsS -o $geo.new "https://download.db-ip.com/free/dbip-country-lite-$(date +%Y-%m).csv.gz" ||
     curl -fsS -o $geo.new "https://download.db-ip.com/free/dbip-country-lite-$(date -d '-10 days' +%Y-%m).csv.gz"; then
    mv $geo.new $geo && chown hackmap: $geo
    (cd /opt/hacktrap && runuser -u hackmap -- /usr/bin/python3 -m pipeline.run --geo $geo)
  else
    echo "No country list. The traps still work, run setup.sh again later."
  fi
fi

echo "== 5/6 Firewall"
sed -e "s/@TRAP_USERS@/$(id -u cowrie), $(id -u aitrap)/" -e "s/@MAP_USER@/$(id -u hackmap)/" \
  "$SRC/server/nftables.conf" > /etc/nftables.conf
nft -c -f /etc/nftables.conf             # check first, then load
systemctl enable -q nftables && systemctl restart nftables

echo "== 6/6 Start"
systemctl daemon-reload
systemctl enable -q cowrie ai-trap hackmap.timer hackmap-backup.timer
systemctl restart cowrie ai-trap hackmap.timer hackmap-backup.timer
[ -z "${LAST_DAY:-}" ] || systemctl enable -q --now hacktrap-stop.timer
sleep 15
"$SRC/server/check.sh"
