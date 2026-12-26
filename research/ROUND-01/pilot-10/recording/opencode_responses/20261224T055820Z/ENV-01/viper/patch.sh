set -e
printf '%s\n' 'deb http://archive.debian.org/debian-security stretch/updates main' > /etc/apt/sources.list
rm -f /etc/apt/sources.list.d/*
apt-get update
apt-get install -y --no-install-recommends 'openjdk-8-jre-headless=8u332-ga-1~deb9u1'
