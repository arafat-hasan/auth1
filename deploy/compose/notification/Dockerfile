# The fake notification service of the local stack; the build context is the repository root.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY deploy/compose/notification ./deploy/compose/notification
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/notification ./deploy/compose/notification

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
COPY --from=build /out/notification /notification
USER 65532:65532
EXPOSE 8025
ENTRYPOINT ["/notification"]
