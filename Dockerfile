# syntax=docker/dockerfile:1
#
# The BotMaker Pilot relay image. Build for the host:
#   docker build -t botmaker-relay .
# With the Pilot web app (an optional named build context; without it the image serves no /p/* page):
#   docker build --build-context pilotweb=../botmaker-pilot/web/dist -t botmaker-relay .
# Both architectures (CI does this on a tag):
#   docker buildx build --platform linux/arm64,linux/amd64 -t ghcr.io/botmakerdev/botmaker-relay:<tag> .
#
# Configuration is the RELAY_* environment only (RELAY_DB_URL, RELAY_DB_USER, RELAY_DB_PASSWORD_FILE, ...). The relay
# binds 127.0.0.1 inside the container, so run it on the host network (or behind a proxy in the same network namespace).

# The Pilot web build. This default is an empty stage; --build-context pilotweb=<dir> replaces it with the directory.
FROM scratch AS pilotweb

# Both base images are pinned by digest (the multi-arch index), the tag kept for reading: the image auto-deploys, so a
# re-pushed tag must not change what it is built from. To update: docker buildx imagetools inspect <image:tag> | grep -m1 Digest

# The build runs on the machine's own platform even for an arm64 image: the jar is the same, and Maven never runs
# under QEMU.
FROM --platform=$BUILDPLATFORM maven:3-eclipse-temurin-25@sha256:76d19431f9ac48f100fc7b0ba10590c643816dfbe302edc8edeca954c4772cbd AS build
WORKDIR /src
# Dependencies first: this layer is rebuilt only when the pom changes.
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q -DskipTests package \
 && mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies \
        -DincludeScope=runtime -DoutputDirectory=target/lib \
 && cp target/botmaker-relay-*.jar target/relay.jar

FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin relay \
 && mkdir -p /srv/web
WORKDIR /app
COPY --from=build /src/target/relay.jar /app/relay.jar
COPY --from=build /src/target/lib /app/lib
COPY --from=pilotweb . /srv/web
ENV RELAY_WEB_DIR=/srv/web
USER 10001:10001
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-XX:+ExitOnOutOfMemoryError", \
            "-cp", "/app/relay.jar:/app/lib/*", "com.botmaker.relay.RelayMain"]
