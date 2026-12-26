#!/bin/sh
set -e
TMP_SRC=/etc/apt/sources.list.d/viper-cve-2021-2163.list
cleanup() { rm -f "$TMP_SRC"; }
trap cleanup EXIT
printf '%s\n' 'deb http://archive.debian.org/debian-security stretch/updates main' > "$TMP_SRC"
apt-get -o Acquire::Check-Valid-Until=false update
apt-get -o Acquire::Check-Valid-Until=false install -y --no-install-recommends --only-upgrade openjdk-8-jre-headless=8u332-ga-1~deb9u1
