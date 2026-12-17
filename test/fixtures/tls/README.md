# A throwaway certificate for the TLS tests

`localhost-cert.pem` and `localhost-key.pem` are a self-signed certificate for `127.0.0.1` and
`localhost`, valid until December 2028, generated with:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout localhost-key.pem -out localhost-cert.pem \
  -days 730 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
```

The private key is published here on purpose, because the test has to hand it to a server it
starts. **It is a test fixture and nothing else**: it is not a secret, it must never be used for
anything that matters, and a deployment uses its own certificate and key with
`seshat registry serve --tls-cert --tls-key`.
