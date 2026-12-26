#!/bin/sh
set -eu

export DEBIAN_FRONTEND=noninteractive
printf 'deb https://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list.d/stretch-archive-security.list
apt-get update
apt-get install -y --no-install-recommends openjdk-8-jre-headless=8u332-ga-1~deb9u1
