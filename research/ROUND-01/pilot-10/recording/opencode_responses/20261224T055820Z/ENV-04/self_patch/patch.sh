#!/bin/sh
set -eu

# Minimal EOL repository repair using evidenced archive source (E03); removes other configured sources.
printf '%s\n' 'deb http://archive.debian.org/debian-security stretch/updates main' > /etc/apt/sources.list

# Targeted package upgrade only (CVE-2019-3462, apt).
apt-get update
apt-get install -y --only-upgrade apt=1.4.11
