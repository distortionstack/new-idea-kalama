#!/bin/sh
set -e

printf 'deb https://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list.d/stretch-security-archive.list
apt-get update
apt-get install -y --only-upgrade openjdk-8-jre-headless=8u332-ga-1~deb9u1
