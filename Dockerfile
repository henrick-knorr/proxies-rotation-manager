FROM golang:1.23-bookworm AS build
WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/proxy-rotation-manager ./cmd/proxy-rotation-manager

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/proxy-rotation-manager /app/proxy-rotation-manager

USER 65532:65532
EXPOSE 1080/tcp 8080/tcp
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 CMD ["/app/proxy-rotation-manager", "healthcheck"]

ENTRYPOINT ["/app/proxy-rotation-manager"]
