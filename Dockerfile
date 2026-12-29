# The auth1 service: one static binary on distroless, as a non-root user (TDD-08 §8). It writes no
# file, so it runs with a read-only root filesystem. Build it with "make image", which stamps the
# version and commit as "make build" does. Update a base image by its tag and digest together.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY migrations ./migrations
COPY internal ./internal
COPY cmd ./cmd
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" -o /out/auth1 ./cmd/auth1

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/auth1 /auth1
# By number: Kubernetes cannot check runAsNonRoot against a user name.
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/auth1"]
