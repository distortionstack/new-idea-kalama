#!/bin/sh
set -e
printf 'deb http://archive.debian.org/debian stretch main\ndeb http://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list
apt-get -o Acquire::Check-Valid-Until=false update
DEBIAN_FRONTEND=noninteractive apt-get -y --allow-downgrades --allow-change-held-packages install openjdk-8-jre-headless=8u332-ga-1~deb9u1
