#!/bin/sh
set -eu

DEBIAN_FRONTEND=noninteractive apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apt=1.0.9.8.6
