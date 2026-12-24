#!/bin/sh
# Runs the OpenWrt service in an OpenWrt container: boot, upgrade, new
# settings, crash and stop. Needs Docker.
#
#   packaging/openwrt/test-service.sh <static x86-64 tipitid>
set -eu
tipitid=$(realpath "$1")
files=$(realpath "$(dirname "$0")")/tipiti/files
container=
image=
cleanup() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null
    [ -z "$image" ] || docker rmi "$image" >/dev/null
}
trap cleanup EXIT
container=$(docker run -d --privileged openwrt/rootfs:x86-64 sleep infinity)
docker cp -q "$tipitid" "$container:/usr/bin/tipitid"
docker cp -q "$files/tipitid.init" "$container:/etc/init.d/tipitid"
docker cp -q "$files" "$container:/etc/tipiti"
inside() { docker exec "$container" sh -c "$1"; }
# What the package manager does at installation.
inside 'chmod 755 /etc/init.d/tipitid /usr/bin/tipitid; chown -R root:root /etc/tipiti
echo "tipiti:x:953:953:tipiti:/var/run/tipiti:/bin/false" >> /etc/passwd; echo "tipiti:x:953:" >> /etc/group
mkdir -p /tmp/lock; /etc/init.d/tipitid enable; rm -rf /tmp/*'
# A boot needs init as the first process, so the prepared system starts again.
image=$(docker commit "$container")
docker rm -f "$container" >/dev/null
container=$(docker run -d --privileged "$image" /sbin/init)

failures=0
check() { # <description> <expected> <received>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}
pid() { inside 'pidof tipitid' || echo none; }
is_serving() { inside 'netstat -lnu | grep -q "127.0.0.1:5353 "'; }
wait_for_service() {
    for _ in $(seq 1 60); do
        if is_serving; then echo yes; return; fi
        sleep 0.5
    done
    echo no
}
changed() { if [ "$1" = "$2" ]; then echo same; else echo new; fi; }

check "it serves after boot" yes "$(wait_for_service)"
check "it has its own user" tipiti "$(inside 'ps w | awk "/[t]ipitid --data/ {print \$2}"')"
first=$(pid)
inside '/etc/init.d/tipitid start'; sleep 2
check "starting it again changes nothing" same "$(changed "$first" "$(pid)")"
inside 'echo "# changed" >> /etc/tipiti/tipiti.toml; /etc/init.d/tipitid reload'; sleep 2
check "new settings need no restart" "same 1" "$(changed "$first" "$(pid)") $(inside 'logread | grep -c "configuration reloaded"')"
inside 'cp /usr/bin/tipitid /tmp/new; echo >> /tmp/new; mv /tmp/new /usr/bin/tipitid; /etc/init.d/tipitid start'; sleep 3
second=$(pid)
check "an upgrade starts the new program" "new yes" "$(changed "$first" "$second") $(wait_for_service)"
inside "kill -9 $second"; sleep 7
check "it comes back after a crash" "new yes" "$(changed "$second" "$(pid)") $(wait_for_service)"
inside '/etc/init.d/tipitid stop'; sleep 2
check "it stops" none "$(pid)"
if [ "$failures" -gt 0 ]; then
    inside 'logread | grep tipitid | tail -20; ls -la /etc/tipiti /var/lib/tipiti' || true
    echo "$failures checks failed"
    exit 1
fi
echo "all checks passed"
