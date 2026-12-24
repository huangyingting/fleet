#!/usr/bin/env bash
# The load generator: wrk (HTTP/1.1), h2load (HTTP/2), trafgen (packets).
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq wrk nghttp2-client netsniff-ng sysstat jq > /dev/null
# A second address for floods (the first stays a legitimate client).
ip addr add 10.80.1.21/24 dev eth0 2>/dev/null || true
wrk --version 2>&1 | head -1; h2load --version | head -1; trafgen -v | head -1
