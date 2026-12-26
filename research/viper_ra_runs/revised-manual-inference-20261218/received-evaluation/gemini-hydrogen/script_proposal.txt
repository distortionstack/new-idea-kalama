#!/bin/sh
set -eu

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --only-upgrade openjdk-8-jre-headless=8u292-b10-0+deb9u1
