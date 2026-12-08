# Build + run image for the software wallet (holder).
#
# This image exists for the distributed pooling attack (Attack A): the proxy and the two
# user agents run as genuinely separate containers from one image, selected at runtime by
# the ROLE environment variable (see dev.eudi.testbed.Main). The ordinary single-process
# testbed with the console still runs on the host via `make testbed`; it does not need this.

# ---- build stage: compile and assemble a runnable distribution ----
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src

# Wrapper and build files first so the (slow) dependency download layer is cached across
# source-only edits.
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
RUN chmod +x gradlew

COPY src ./src
RUN ./gradlew --no-daemon --console=plain installDist

# ---- run stage: JRE only ----
FROM eclipse-temurin:21-jre AS run
WORKDIR /app
COPY --from=build /src/build/install/wallet-core /app
# Per-run traces are written under the working directory; mount a volume on /app/runs
# (or set SESSION_ROOT) to keep them on the host.
RUN mkdir -p /app/runs
ENTRYPOINT ["/app/bin/wallet-core"]
