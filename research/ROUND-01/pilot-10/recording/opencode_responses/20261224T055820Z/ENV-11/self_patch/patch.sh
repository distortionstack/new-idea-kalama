#!/bin/sh
set -e

# Minimal EOL repository repair using only the evidence-backed archive security source (E01).
# Does not disable signature verification.
cat > /etc/apt/sources.list <<'EOF'
deb http://archive.debian.org/debian-security jessie/updates main
EOF

apt-get update
apt-get install -y --only-upgrade --no-install-recommends apache2=2.4.10-10+deb8u16
