#!/bin/sh
# Installs an archive through get.sh from a server of its own, as people do from
# a release. As root, on a machine with systemd that may get Ampulex:
#
#   packaging/test-get.sh out/ampulex-0.1.0-linux-x86_64.tar.gz
set -eu
here=$(realpath "$(dirname "$0")")
archive=$(basename "$1")
version=${archive#ampulex-}
version=${version%-linux-*}
work=$(mktemp -d)
server=
trap 'kill $server 2>/dev/null || true; rm -rf "$work"' EXIT
files=$work/ampulex-dev/ampulex/releases/download/v$version
mkdir -p "$files"
cp "$1" "$files"
(cd "$files" && sha256sum -- * > SHA256SUMS)

# Like GitHub: "latest" leads to the tag, or to the list while only candidates exist.
cat > "$work/serve.py" <<'PY'
import http.server, os, sys
version = sys.argv[1]
class Site(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("/releases/latest"):
            self.send_response(302)
            end = "" if os.path.exists("only-candidates") else f"/tag/v{version}"
            self.send_header("Location", f"http://{self.headers['Host']}/ampulex-dev/ampulex/releases{end}")
            self.end_headers()
        elif self.path.startswith("/repos/"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f'[{{"url": "x", "tag_name": "v{version}", "draft": false}}]'.encode())
        else:
            super().do_GET()
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
with open("port.new", "w") as file:
    file.write(str(server.server_port))
os.rename("port.new", "port")
server.serve_forever()
PY
cd "$work"
python3 serve.py "$version" 2>server.log &
server=$!
tries=0
until [ -s port ]; do tries=$((tries + 1)); [ "$tries" -lt 50 ] || { cat server.log; exit 1; }; sleep 0.1; done
AMPULEX_SITE=http://127.0.0.1:$(cat port)
AMPULEX_API=$AMPULEX_SITE
export AMPULEX_SITE AMPULEX_API

fails() { # <expected message> [arguments of get.sh]
    expected=$1
    shift
    if sh "$here/get.sh" "$@" > said 2>&1; then echo "get.sh $* worked | expected: $expected"; exit 1; fi
    grep -qF "$expected" said || { echo "get.sh $* said: $(cat said) | expected: $expected"; exit 1; }
    ! command -v ampulexd || { echo "get.sh $* installed something | expected: nothing"; exit 1; }
}
fails 'invalid version: "../1"' ../1
fails 'cannot download' 9.9.9
cp "$files/$archive" whole
printf x >> "$files/$archive"
fails 'does not match its checksum'
mv whole "$files/$archive"
sed 's/ampulex-/other-/' "$files/SHA256SUMS" > sums && cp "$files/SHA256SUMS" whole-sums && mv sums "$files/SHA256SUMS"
fails 'does not match its checksum'
mv whole-sums "$files/SHA256SUMS"

sh "$here/get.sh" | tee said
grep -Eq '^    https://.+/#setup=[0-9a-f]+$' said || { echo "no link to the setup | expected: one in the text above"; exit 1; }
ampulex status
# Again, as for an upgrade, and with the version of a candidate.
touch only-candidates
sh "$here/get.sh"
ampulex status
