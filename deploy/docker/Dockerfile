FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/anyproxy ./cmd/anyproxy

FROM alpine:3.20
RUN apk add --no-cache ca-certificates iptables ipset
COPY --from=build /out/anyproxy /usr/local/bin/anyproxy
COPY configs/config.example.json /etc/anyproxy/config.json
EXPOSE 1080 2323
ENTRYPOINT ["/usr/local/bin/anyproxy", "-config", "/etc/anyproxy/config.json"]
