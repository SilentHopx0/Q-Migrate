FROM golang:1.27.4-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /qmigrate-server ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates && adduser -D -u 10001 qmigrate
WORKDIR /app
RUN mkdir -p /app/data && chown -R qmigrate:qmigrate /app/data

COPY --from=builder /qmigrate-server /usr/local/bin/qmigrate-server

USER qmigrate
EXPOSE 8080
ENV QMIGRATE_BIND_HOST=0.0.0.0
ENV QMIGRATE_PORT=8080
ENV QMIGRATE_DB_PATH=/app/data/qmigrate.db

CMD ["qmigrate-server"]
