# Multi-stage build: produces a ~15MB static non-root container image
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /out/obserai-agent ./cmd/agent

FROM gcr.io/distroless/static-debian12:nonroot
USER 10001:10001
COPY --from=builder /out/obserai-agent /usr/local/bin/obserai-agent
ENTRYPOINT ["/usr/local/bin/obserai-agent"]
