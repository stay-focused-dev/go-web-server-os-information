# How to run

```bash
openssl req -x509 -newkey rsa:4096 -keyout /tmp/server.key -out /tmp/server.crt -days 365 -nodes -subj "/CN=localhost" 
go run cmd/http2server/main.go -key-path /tmp/server.key -crt-path /tmp/server.crt
```