#!/bin/sh
# Starts the image and checks that DNS and the panel work and that the core
# does not run as root:  packaging/test-image.sh <image>
set -eu
image=$1
container=$(docker run -d -p 127.0.0.1:18053:8053 "$image")
program=$(mktemp)
trap 'docker logs "$container"; docker rm -fv "$container" >/dev/null; rm -rf "$program" "${work:-}"' EXIT
docker cp -q "$container:/usr/bin/ampulexd" "$program"
"$(dirname "$0")/test-relocations.sh" "$program"
for _ in $(seq 1 60); do
    curl -fsS http://127.0.0.1:18053/api/v1/info && break
    sleep 0.5
done
docker exec "$container" /usr/bin/ampulex status
# The command of the image's health check.
docker exec "$container" /usr/bin/ampulexd health
# The commands of the guide. The image has no shell, so a second container runs them.
work=$(mktemp -d)
by_hand() { docker run --rm --volumes-from "$container" -v "$work":/backup "$image" "$@"; }
by_hand backup /backup/ampulex.backup
docker stop "$container" >/dev/null
by_hand restore /backup/ampulex.backup
docker start "$container" >/dev/null
for _ in $(seq 1 60); do
    docker exec "$container" /usr/bin/ampulexd health 2>/dev/null && break
    sleep 0.5
done
docker exec "$container" /usr/bin/ampulexd health
# Columns: process id, user id, command.
processes=$(docker top "$container" -eo pid,uid,args)
echo "$processes"
echo "$processes" | grep -Eq '^ *[0-9]+ +953 .*--supervised' || { echo "expected: the core as user 953"; exit 1; }
