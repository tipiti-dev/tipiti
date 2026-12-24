#!/bin/sh
# Starts the image and checks that DNS and the panel work and that the core
# does not run as root:  packaging/test-image.sh <image>
set -eu
container=$(docker run -d -p 127.0.0.1:18053:8053 "$1")
trap 'docker logs "$container"; docker rm -fv "$container" >/dev/null' EXIT
for _ in $(seq 1 60); do
    curl -fsS http://127.0.0.1:18053/api/v1/info && break
    sleep 0.5
done
docker exec "$container" /usr/bin/tipiti status
# Columns: process id, user id, command.
processes=$(docker top "$container" -eo pid,uid,args)
echo "$processes"
echo "$processes" | grep -Eq '^ *[0-9]+ +953 .*--supervised' || { echo "expected: the core as user 953"; exit 1; }
