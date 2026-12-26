#!/bin/sh
set -e
# Minimal repo repair using evidenced archive.debian.org buster source host (E01, F09/F10).
# Existing sources are replaced because buster is EOSL; signature verification is not disabled.
cat > /etc/apt/sources.list <<'EOF'
deb http://archive.debian.org/debian buster main
deb http://archive.debian.org/debian-security buster/updates main
EOF
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2=2.4.59-1~deb10u1
