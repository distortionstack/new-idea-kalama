#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --only-upgrade --no-install-recommends "apache2=2.4.67-1~deb11u3"
