FROM golang:1.24-alpine

WORKDIR /app

COPY . .

RUN go build -o webhook main.go

RUN apk add --no-cache curl
RUN curl -LO "https://dl.k8s.io/release/v1.29.0/bin/linux/amd64/kubectl"
RUN install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl

EXPOSE 8443

CMD ["./webhook"]
