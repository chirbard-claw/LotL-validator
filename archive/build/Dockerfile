FROM golang:1.25.6-bookworm

WORKDIR /build

RUN apt-get update && apt-get install -y \
    gcc g++ musl-tools \
    && rm -rf /var/lib/apt/lists/*

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=1 go build -o gtfoai ./cmd/gtfoai
