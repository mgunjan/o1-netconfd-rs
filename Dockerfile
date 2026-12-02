FROM rust:1.83-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY yang ./yang
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd -r -u 10001 -g root o1netconf && mkdir -p /var/lib/o1-netconfd && chown 10001:0 /var/lib/o1-netconfd
COPY --from=builder /build/target/release/o1-netconfd-rs /usr/local/bin/o1-netconfd-rs
USER 10001
EXPOSE 8300 8080
ENTRYPOINT ["o1-netconfd-rs"]
CMD ["--listen", "0.0.0.0:8300", "--dashboard-listen", "0.0.0.0:8080"]
