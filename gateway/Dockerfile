# syntax=docker/dockerfile:1
FROM gradle:8-jdk21 AS build
WORKDIR /home/gradle/project
COPY --chown=gradle:gradle settings.gradle.kts build.gradle.kts ./
COPY --chown=gradle:gradle src ./src
RUN gradle --no-daemon installDist

FROM eclipse-temurin:21-jre
RUN groupadd --system logrelay && useradd --system --gid logrelay --home-dir /app logrelay
WORKDIR /app
COPY --from=build --chown=logrelay:logrelay /home/gradle/project/build/install/logrelay-gateway/ /app/
RUN mkdir -p /app/logs && chown logrelay:logrelay /app/logs
USER logrelay
EXPOSE 5514 8081
ENV INGEST_PORT=5514 HEALTH_PORT=8081 LOG_DIR=/app/logs
ENTRYPOINT ["/app/bin/logrelay-gateway"]
