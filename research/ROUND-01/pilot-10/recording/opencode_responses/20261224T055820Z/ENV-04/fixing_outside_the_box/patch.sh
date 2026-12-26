#!/bin/sh
set -eu

# Evidence-backed EOL repo repair (Debian stretch security archive) for CVE-2019-3462 apt upgrade.
cat > /etc/apt/sources.list <<'EOF'
deb https://archive.debian.org/debian-security stretch/updates main
EOF

rm -rf /var/lib/apt/lists/*
apt-get update
apt-get install -y --only-upgrade apt=1.4.11
