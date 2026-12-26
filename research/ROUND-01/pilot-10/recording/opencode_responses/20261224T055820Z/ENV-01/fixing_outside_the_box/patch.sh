#!/bin/sh
set -e

cat > /etc/apt/sources.list <<'EOF'
deb http://archive.debian.org/debian stretch main
deb http://archive.debian.org/debian-security stretch/updates main
EOF

apt-get -o Acquire::Check-Valid-Until=false update
apt-get -o Acquire::Check-Valid-Until=false install -y --no-install-recommends \
  openjdk-8-jre-headless=8u332-ga-1~deb9u1
