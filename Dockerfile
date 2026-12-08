# Chainguard Java 27 JRE, pinned to the Linux amd64 and arm64 image index.
FROM cgr.dev/chainguard/jre:latest@sha256:5c21a9bb5f893590ca0fc3cd9d14d518466695d2ee037d058f2be64d809820e6
LABEL maintainer="gsasikumar@github"

COPY --chmod=0444 build/libs/forwardsecrecy.jar /forwardsecrecy.jar
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/bin/java", "-jar", "/forwardsecrecy.jar"]
