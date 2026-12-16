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
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/codiprobe ./cmd/codiprobe

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/codiprobe /usr/local/bin/codiprobe
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/codiprobe"]
