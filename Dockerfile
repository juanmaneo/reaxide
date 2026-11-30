FROM docker.io/library/node:26.13.1-bookworm-slim AS oracle-node
FROM docker.io/library/rust:1.99.1-bookworm

COPY --from=oracle-node /usr/local/ /usr/local/
RUN rustup component add clippy rustfmt llvm-tools-preview

ENV CARGO_HOME=/usr/local/cargo
WORKDIR /workspace
CMD ["bash"]
