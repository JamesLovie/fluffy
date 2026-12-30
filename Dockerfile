FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /fluffy ./cmd/fluffy

FROM ubuntu:24.04
RUN --mount=type=tmpfs,target=/var/lib/apt/lists --mount=type=tmpfs,target=/var/cache/apt \
	apt-get update && apt-get install -y --no-install-recommends nftables ca-certificates
COPY --from=build /fluffy /usr/local/bin/fluffy
HEALTHCHECK --interval=1m --timeout=5s CMD ["fluffy", "status"]
ENTRYPOINT ["fluffy"]
CMD ["run"]
