FROM gcr.io/distroless/static:latest

ARG TARGETOS TARGETARCH

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="dabula" \
      org.opencontainers.image.description="A production-hardened fork of Slack Nebula with multi-uplink failover, anti-DPI probing, exit NAT, egress proxy, control plane, and PQC handshakes" \
      org.opencontainers.image.vendor="Dabula" \
      org.opencontainers.image.source="https://github.com/nikgrebnev/dabula" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY build/$TARGETOS-$TARGETARCH/nebula /nebula
COPY build/$TARGETOS-$TARGETARCH/nebula-cert /nebula-cert

VOLUME ["/config"]

ENTRYPOINT ["/nebula"]
# Allow users to override the args passed to nebula
CMD ["-config", "/config/config.yml"]
