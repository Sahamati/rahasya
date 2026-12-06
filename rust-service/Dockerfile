# Linux amd64 and arm64 index for the shell-free glibc runtime.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:4f076ea9e26eb05353ab8aa0af7c43f0f6086152a52dc30b212dbdd7147565c3
ARG TARGETARCH
COPY --chmod=0555 ${TARGETARCH}/rahasya-service /usr/local/bin/rahasya-service
COPY ${TARGETARCH}/lib/ /opt/rahasya/lib/
ENV LD_LIBRARY_PATH=/opt/rahasya/lib
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/rahasya-service"]
