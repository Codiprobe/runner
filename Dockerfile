# Build from this directory: docker build -t codiprobe .
# Images by digest: a tag can be moved.
ARG GO_IMAGE=golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
# Cross-compiles on the build machine, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
ARG VERSION=dev
ARG TARGETOS TARGETARCH TARGETVARIANT
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/codiprobe ./cmd/codiprobe && mkdir /out/config

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/codiprobe /usr/local/bin/codiprobe
# Where `login` keeps this runner's key. Mount a volume here to keep it.
COPY --from=build --chown=65532:65532 /out/config /config
ENV CODIPROBE_CONFIG=/config/runner.json
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/codiprobe"]
