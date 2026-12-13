# TLS Certificates

`nginx_gateway` (`docker-compose.prod.yml`) mounts this directory at `/etc/nginx/certs:ro` and requires:

- `fullchain.pem`: X.509 certificate chain (PEM).
- `privkey.pem`: Matching RSA or ECDSA private key (PEM).

`nginx/nginx.prod.conf` enforces `ssl_protocols TLSv1.3`. Certificate and key files (`*.pem`, `*.key`, `*.crt`) are ignored by `.gitignore` and must never be committed.

## Local Development Certificate Generation

Generate an ephemeral self-signed `localhost` certificate before running `docker-compose.prod.yml` locally:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout nginx/certs/privkey.pem \
  -out nginx/certs/fullchain.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

For real deployments, provide CA-issued certificates outside version control.
