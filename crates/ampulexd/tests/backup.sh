#!/bin/sh
# Backup and restore with the accounts of a real installation. Needs root and
# curl:
#
#   crates/ampulexd/tests/backup.sh target/debug/ampulexd
set -eu

work=$(mktemp -d)
chmod 755 "$work"
ampulexd=$work/ampulexd
cp "$1" "$ampulexd"
failures=0
daemon=

check() { # <description> <expected> <actual>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}
cleanup() {
    [ -z "$daemon" ] || kill "$daemon" 2>/dev/null || true
    wait
    rm -rf "$work"
}
trap cleanup EXIT

for name in ampulex ampulex-proxy; do
    grep -q "^$name:" /etc/passwd || useradd -r -M "$name" 2>/dev/null || adduser -S -D -H "$name"
done
run() { # <machine> <command...>
    machine=$work/$1; shift
    "$ampulexd" "$@" --config "$machine/ampulex/ampulex.toml" --data "$machine/data"
}
machine() { # <name>
    mkdir -p "$work/$1/ampulex"
    printf '%s\n' '[dns]' 'bind = ["127.0.0.1"]' 'port = 5399' '[panel]' 'bind = ["127.0.0.1"]' 'port = 18099' \
        '[proxy]' 'enabled = true' 'bind = ["127.0.0.1"]' 'port = 18098' '[enroll]' 'bind = ["127.0.0.1"]' \
        'port = 18097' 'test_port = 18096' '[filter]' 'list = []' "# $1" > "$work/$1/ampulex/ampulex.toml"
}
start() { # <machine>
    # Not with "run": "$!" would be a shell around the daemon, which goes on
    # when that shell is ended.
    "$ampulexd" run --config "$work/$1/ampulex/ampulex.toml" --data "$work/$1/data" >>"$work/log" 2>&1 &
    daemon=$!
    for _ in $(seq 1 100); do
        if [ -f "$work/$1/data-proxy/intermediate-cert.pem" ] && run "$1" health 2>/dev/null; then return; fi
        sleep 0.2
    done
    cat "$work/log"; echo "FAILED: the daemon did not start"; exit 1
}
stop() { kill "$daemon"; wait "$daemon" || true; daemon=; }
# Mode, owner and name of everything that is not made again.
owners() { # <machine>
    (cd "$work/$1" && find data data-proxy ampulex \( -name lists -o -name log -o -name url-rules -o -name before-restore \) \
        -prune -o -printf '%m %u %p\n' | grep -v -e local.json -e dns.addr | sort -k3)
}
login() { # <password>
    curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "{\"password\":\"$1\"}" \
        http://127.0.0.1:18099/api/v1/login
}

machine old
echo 'password of the old one' | run old set-password >/dev/null
start old
backup=$work/ampulex.backup
run old backup "$backup"
check "only its owner reads the backup" "600 root" "$(stat -c '%a %U' "$backup")"
check "tar can read it" "ampulex-backup.json ampulex.toml" "$(tar -tzf "$backup" | head -2 | tr '\n' ' ' | sed 's/ $//')"
check "a running daemon is not replaced" refused "$(run old restore "$backup" 2>/dev/null || echo refused)"
fingerprint=$(cksum < "$work/old/data-proxy/root-key.pem")
stop
before=$(owners old)

machine new
run new restore "$backup"
check "owners and modes are those of the old machine" "$before" "$(owners new)"
check "the CA is the old one" "$fingerprint" "$(cksum < "$work/new/data-proxy/root-key.pem")"
start new
check "the old password works" 200 "$(login 'password of the old one')"
check "the running daemon kept the CA" "$fingerprint" "$(cksum < "$work/new/data-proxy/root-key.pem")"
stop

# A core that was taken over leaves ways to files that it may not read.
ln -s "$work/new/data-proxy/root-key.pem" "$work/new/data/soft"
ln -s "$work/new/data-proxy" "$work/new/data/directory"
ln "$work/new/data-proxy/root-key.pem" "$work/new/data/hard"
check "a planted hard link is refused" refused "$(run new backup "$work/planted" 2>/dev/null || echo refused)"
rm "$work/new/data/hard"
run new backup "$work/planted" >/dev/null
check "the key of the CA is in the backup once" proxy/root-key.pem \
    "$(tar -tzf "$work/planted" | grep -e soft -e directory -e root-key)"
rm "$work/new/data/soft" "$work/new/data/directory"

# A restore as root must not write where the core leads it.
mkdir "$work/outside"
ln -s "$work/outside" "$work/new/data/restore.tmp"
ln -s "$work/outside" "$work/new/data/before-restore.link"
run new restore "$backup" >/dev/null
check "nothing was written through a planted link" "" "$(ls "$work/outside")"

[ "$failures" = 0 ] || { echo "$failures checks failed"; exit 1; }
echo "all checks passed"
