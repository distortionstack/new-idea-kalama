#!/bin/sh
set -e
printf 'deb http://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list
apt-get -y update
apt-get -y --only-upgrade install apt=1.4.11
