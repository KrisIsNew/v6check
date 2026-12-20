# syntax=docker/dockerfile:1

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY assets assets
RUN cargo build --release --locked

# The binary is static and needs no shell, libc or CA bundle: it speaks
# plain DNS and bare TCP only. /etc/resolv.conf is provided by the runtime.
FROM scratch
COPY --from=build /src/target/release/v6check /v6check
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/v6check"]
