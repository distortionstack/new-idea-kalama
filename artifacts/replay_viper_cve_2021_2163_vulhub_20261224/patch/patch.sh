#!/bin/sh
set -e
printf '%s\n' 'deb http://archive.debian.org/debian stretch main' 'deb http://archive.debian.org/debian-security stretch/updates main' > /etc/apt/sources.list
apt-get -o Acquire::Check-Valid-Until=false -o Acquire::AllowInsecureRepositories=true update
DEBIAN_FRONTEND=noninteractive apt-get --allow-unauthenticated install -y --no-install-recommends openjdk-8-jre-headless=8u332-ga-1~deb9u1
