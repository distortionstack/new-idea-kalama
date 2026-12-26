#!/bin/sh
set -e

# Minimal EOL Debian 10 (buster) repo repair using evidence-backed archive source (E01).
# Signature verification is not disabled.
cat > /etc/apt/sources.list <<'EOF'
deb http://archive.debian.org/debian buster main
deb http://archive.debian.org/debian-security buster/updates main
EOF

# Archived releases may be past Valid-Until; this does not disable signature verification.
rm -f /etc/apt/apt.conf.d/99archive-valid-until
printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99archive-valid-until

apt-get -o Acquire::Check-Valid-Until=false update
apt-get install -y --only-upgrade --no-install-recommends apache2=2.4.59-1~deb10u1
