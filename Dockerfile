FROM rust:1.96.0-slim-bookworm AS builder
ARG TARGETARCH
WORKDIR /work
COPY mesosphere ./mesosphere
COPY lightcone ./lightcone
WORKDIR /work/lightcone
ENV CARGO_TARGET_DIR=/work/target
RUN case "${TARGETARCH:-amd64}" in \
        amd64) target="x86_64-unknown-linux-musl" ;; \
        arm64) target="aarch64-unknown-linux-musl" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && rustup target add "${target}" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${target}" \
    && cp "/work/target/${target}/release/lightcone" /work/lightcone-bin

FROM scratch
COPY --from=builder /work/lightcone-bin /lightcone
COPY lightcone/LICENSE lightcone/THIRD_PARTY_NOTICES.md /licenses/
USER 65532:65532
EXPOSE 8810 8811
ENTRYPOINT ["/lightcone"]
