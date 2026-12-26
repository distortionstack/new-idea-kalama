#!/bin/sh
set -eu

# Minimal EOL repository repair using evidenced archive.debian.org jessie-security source.
cat > /etc/apt/sources.list.d/kalama-cve-2019-3462.list <<'EOF'
deb http://archive.debian.org/debian-security jessie/updates main
EOF

apt-get -o Acquire::Check-Valid-Until=false update
apt-get -o Acquire::Check-Valid-Until=false install -y --only-upgrade apt

# Remove temporary repository artifact created by this script.
rm -f /etc/apt/sources.list.d/kalama-cve-2019-3462.list
