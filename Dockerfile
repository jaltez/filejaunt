# fj-relay — filejaunt's signaling relay, ready for any Docker host
# (Dokploy, Fly, plain docker). Context: repository root.
#
#   docker build -t fj-relay .
#   docker run -p 8088:8088 fj-relay          # ws://host:8088/ws
#
# Behind Dokploy's Traefik: expose port 8088, route relay.example.com → 8088;
# Traefik terminates TLS (clients then use wss://). The per-IP caps key on the
# CLIENT address, which only X-Forwarded-For carries, and the relay reads that
# header only when told how many proxy hops to trust. FJ_TRUSTED_PROXIES=N
# takes the entry N positions from the END of the joined X-Forwarded-For list
# (the relay joins repeated header lines): N is the number of proxies in front
# of the relay that are configured to append the address they saw. A client
# can only write at the FRONT of the list, so that entry is honest.
#   client → Traefik → relay               N=1
#   client → Cloudflare → Traefik → relay  N=2, ONLY when Traefik trusts the
#     headers Cloudflare sends (forwardedHeaders.trustedIPs with Cloudflare's
#     ranges, or forwardedHeaders.insecure): the list then ends with
#     "client, <cloudflare edge>". Otherwise Traefik drops what Cloudflare
#     wrote and the list is just "<cloudflare edge>": N=1 keys every
#     Cloudflare visitor by edge address, N=2 falls back to one bucket for
#     the whole site, and no value names the real client.
#   docker run -e FJ_TRUSTED_PROXIES=1 -p 127.0.0.1:8088:8088 fj-relay
# With FJ_TRUSTED_PROXIES above 0 NEVER expose port 8088 directly (as in
# `-p 8088:8088` above): a client that reaches the relay itself can forge
# X-Forwarded-For and mint a fresh bucket per request. Bind it to loopback or
# keep it on the proxy's private network; 0 (the default) is the only value
# that is safe for a directly exposed relay.
FROM rust:1.100.0-slim-bookworm AS build
WORKDIR /src

# workspace manifests first: dependency layers stay cached across code changes
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY crates crates
COPY tests tests

# the image already carries the pinned toolchain; drop the pin file so rustup
# does not try to install its rustfmt/clippy components inside the build
RUN rm -f rust-toolchain.toml

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p fj-relay \
    && cp target/release/fj-relay /fj-relay

# glibc runtime only: no shell, no package manager, runs as nonroot
FROM gcr.io/distroless/cc-debian12
COPY --from=build /fj-relay /usr/local/bin/fj-relay
EXPOSE 8088
USER nonroot
ENTRYPOINT ["/usr/local/bin/fj-relay"]
CMD ["8088"]
