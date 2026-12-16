#!/bin/sh
# Usage: test/kill-switch.sh IMAGE
# With no tunnel up, non-root traffic must be blocked and root traffic allowed.
set -u
image=${1:?usage: $0 IMAGE}
docker run --rm --cap-add=NET_ADMIN "$image" sh -c '
  url=https://ifconfig.co/ip
  if su nobody -s /bin/sh -c "curl -s -m 8 -o /dev/null $url"; then echo "FAIL: non-root got out"; exit 1; fi
  echo "ok: non-root blocked"
  curl -s -m 8 -o /dev/null $url || { echo "FAIL: root blocked"; exit 1; }
  echo "ok: root allowed"
  nft list table inet killswitch'
