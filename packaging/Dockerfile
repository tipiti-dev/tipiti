# Builds the full image:  docker build -f packaging/Dockerfile -t tipiti .
#
#   docker run -d --name tipiti -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v tipiti-config:/etc/tipiti -v tipiti-data:/var/lib tipiti

FROM oven/bun:1-alpine AS panel
WORKDIR /src/ui
COPY ui/package.json ui/bun.lock ./
RUN bun install --frozen-lockfile
COPY ui .
RUN bun run build

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc g++ make perl mimalloc
WORKDIR /src
COPY . .
COPY --from=panel /src/ui/dist ui/dist
# The allocator of musl makes the compiler slow. The programs do not use this one.
RUN LD_PRELOAD=$(echo /usr/lib/libmimalloc.so.?) cargo build --release --locked -p tipitid -p tipiti-cli
# The daemon starts as root only to split into these two users.
RUN mkdir -p /image/etc/tipiti /image/usr/bin /image/var/lib \
 && cp target/release/tipitid target/release/tipiti /image/usr/bin/ \
 && printf 'root:x:0:0::/:/\ntipiti:x:953:953::/:/\ntipiti-proxy:x:954:954::/:/\n' > /image/etc/passwd \
 && cp packaging/container.toml /image/etc/tipiti/tipiti.toml

# Nothing but two static programs: no shell, no libraries.
FROM scratch
COPY --from=build /image /
VOLUME ["/etc/tipiti", "/var/lib"]
EXPOSE 53/udp 53/tcp 8053 8080 8081 8082
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/bin/tipiti", "status"]
ENTRYPOINT ["/usr/bin/tipitid"]
