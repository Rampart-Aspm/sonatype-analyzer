# docker build -t sonatype-analyzer --build-arg VERSION=0.1.0 .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY *.go ./
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /analyzer .

# distroless static keeps the CA certificates: the analyzer speaks HTTPS to Sonatype, which a `scratch` image cannot verify.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /analyzer /analyzer
EXPOSE 50051
USER 65532:65532
ENTRYPOINT ["/analyzer"]
