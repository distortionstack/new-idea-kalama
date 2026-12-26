#!/usr/bin/env bash
set -eu

export DEBIAN_FRONTEND=noninteractive

# Debian 9 (stretch) is EOSL; use evidenced archive repositories only.
printf '%s\n' \
  'deb http://archive.debian.org/debian stretch main' \
  'deb http://archive.debian.org/debian-security stretch/updates main' \
  > /etc/apt/sources.list

rm -f /etc/apt/sources.list.d/*.list

apt-get -o Acquire::Check-Valid-Until=false update
apt-get -o Acquire::Check-Valid-Until=false install --only-upgrade -y --no-install-recommends apt=1.4.11

# Remove temporary APT metadata artifacts created by update.
apt-get clean
rm -rf /var/lib/apt/lists/*
