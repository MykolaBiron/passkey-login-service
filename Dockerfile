# syntax=docker/dockerfile:1.7

# 1. Frontend: build the React SPA into Spring Boot's static resources.
FROM node:24-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY frontend/ ./
RUN npm run build

# 2. Backend: package the jar (tests run in CI, not in the image build).
FROM eclipse-temurin:25-jdk-alpine AS backend
WORKDIR /src
COPY mvnw pom.xml ./
COPY .mvn .mvn
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q dependency:go-offline
COPY src src
COPY --from=frontend /src/src/main/resources/static src/main/resources/static
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q -DskipTests package \
    && java -Djarmode=tools -jar target/passkey-login-service-*.jar extract --layers --launcher --destination /extracted

# 3. Runtime: JRE only, non-root, layers ordered from least to most frequently changed.
FROM eclipse-temurin:25-jre-alpine
# Pick up OS security fixes published after the base image was built (Trivy gates on these).
RUN apk upgrade --no-cache     && addgroup -S app && adduser -S -G app -u 10001 app
WORKDIR /app
COPY --from=backend /extracted/dependencies/ ./
COPY --from=backend /extracted/spring-boot-loader/ ./
COPY --from=backend /extracted/snapshot-dependencies/ ./
COPY --from=backend /extracted/application/ ./
USER 10001
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=40s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/actuator/health/readiness || exit 1
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
