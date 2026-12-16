# Build from this directory: docker build -t codiprobe .
ARG GO_VERSION=1.27.5
# Cross-compiles on the build machine, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
ARG VERSION=dev
ARG TARGETOS TARGETARCH TARGETVARIANT
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/codiprobe ./cmd/codiprobe && mkdir /out/config

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/codiprobe /usr/local/bin/codiprobe
# Where `login` keeps this runner's key. Mount a volume here to keep it.
COPY --from=build --chown=65532:65532 /out/config /config
ENV CODIPROBE_CONFIG=/config/runner.json
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/codiprobe"]
