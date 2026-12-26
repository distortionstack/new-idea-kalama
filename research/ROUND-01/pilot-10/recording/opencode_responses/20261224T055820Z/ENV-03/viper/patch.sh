#!/bin/sh
set -e
printf '%s\n' 'deb https://security.debian.org/debian-security bullseye-security main' > /etc/apt/sources.list.d/viper-security.list
apt-get update
apt-get install -y --only-upgrade apache2=2.4.67-1~deb11u3
