# TLS Testing Guide for Ᾰenebris

This document describes how to test all TLS/SSL features in Ᾰenebris. Run every command from the project directory.

## Prerequisites

1. Generate test certificates:
```bash
./examples/generate-test-certs.sh
```

2. Start test backend servers:
```bash
# Terminal 1: Main backend on port 8000
python3 examples/test_backend_multi.py 8000

# Terminal 2 (for SNI testing): API backend on port 8001
python3 examples/test_backend_multi.py 8001

# Terminal 3 (for SNI testing): Web backend on port 8002
python3 examples/test_backend_multi.py 8002
```

## Test 1: Single Certificate HTTPS

**Config:** `examples/config-https.yaml`

**Start proxy:**
```bash
just https
```

**Tests:**

### Test HTTP to HTTPS Redirect
```bash
# The plain listener on 8080 sends every visitor to the TLS listener on 8443
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' http://localhost:8080/

# Expected: 301 https://localhost:8443/
```

When visitors reach the TLS listener under another port than the one in the config, for example through a Docker port mapping, name that port next to `redirect_https`:
```yaml
  - port: 8080
    redirect_https: true
    redirect_port: 443
```

### Test HTTPS Connection
```bash
# Make HTTPS request (-k ignores self-signed cert)
curl -k https://localhost:8443/

# Expected: Response from backend server
```

### Test TLS 1.3
```bash
# Verify TLS 1.3 is available
openssl s_client -connect localhost:8443 -tls1_3 < /dev/null 2>&1 | grep "New,"

# Expected: New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
```

### Test TLS 1.2
```bash
# Verify TLS 1.2 is also supported
openssl s_client -connect localhost:8443 -tls1_2 < /dev/null 2>&1 | grep "New,"

# Expected: New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
```

### Test TLS 1.1 Rejected
```bash
# Verify old TLS is rejected. SECLEVEL=0 makes OpenSSL offer it at all
openssl s_client -connect localhost:8443 -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' < /dev/null 2>&1 | grep -i "alert"

# Expected: a line with "tlsv1 alert protocol version"
```

### Test Security Headers
```bash
# Print the headers of the response, without its body
curl -k -s -o /dev/null -D - https://localhost:8443/

# Expected headers, among others:
# - strict-transport-security: max-age=2592000; includeSubDomains
# - content-security-policy: default-src 'self'; ...
# - x-frame-options: DENY
# - x-content-type-options: nosniff
# - referrer-policy: strict-origin-when-cross-origin
# - permissions-policy: geolocation=(), ...
# - expect-ct: max-age=86400, enforce
# - server: Aenebris
```

This is the `default` set. `security_headers: strict`, `testing` or `off` at the top level of the config picks another one. Whatever the set, a policy that the backend sends itself is left as it is.

### Test HTTP/2
```bash
# Verify HTTP/2 is negotiated via ALPN
curl -k -s -o /dev/null --http2 -v https://localhost:8443/ 2>&1 | grep "ALPN"

# Expected: a line like "ALPN: server accepted h2"
```

## Test 2: SNI (Server Name Indication)

**Config:** `examples/config-sni.yaml`

**Start proxy:**
```bash
just sni
```

**Tests:**

### Test SNI for api.localhost
```bash
# Answered by the backend on port 8001
curl -k https://api.localhost:8443/

# Verify correct certificate
openssl s_client -connect localhost:8443 -servername api.localhost < /dev/null 2>&1 | grep "subject"

# Expected: subject=CN=api.localhost, O=Aenebris Test, C=US
```

### Test SNI for web.localhost
```bash
# Answered by the backend on port 8002
curl -k https://web.localhost:8443/

# Verify correct certificate
openssl s_client -connect localhost:8443 -servername web.localhost < /dev/null 2>&1 | grep "subject"

# Expected: subject=CN=web.localhost, O=Aenebris Test, C=US
```

### Test Default Certificate
```bash
# No route has this name, so the proxy answers 404 itself
curl -k https://unknown.localhost:8443/

# Verify default certificate is used
openssl s_client -connect localhost:8443 -servername unknown.localhost < /dev/null 2>&1 | grep "subject"

# Expected: subject=CN=default.localhost, O=Aenebris Test, C=US
```

## Test 3: Security Validation

### Test Strong Ciphers Only
```bash
# Offer nothing but a CBC cipher without forward secrecy (should fail)
openssl s_client -connect localhost:8443 -tls1_2 -cipher AES128-SHA < /dev/null 2>&1 | grep -i "alert"

# Expected: a line that ends with "SSL alert number 40" (handshake failure)
```

### Test HSTS
```bash
# Over TLS the browser is told to use HTTPS from now on
curl -k -s -o /dev/null -D - https://localhost:8443/ | grep -i "strict-transport"

# Expected: strict-transport-security: max-age=2592000; includeSubDomains
```

A plain listener never sends the header, because a browser has to ignore it there.

### Test X-Powered-By Removal
```bash
# Verify X-Powered-By is stripped
curl -k -s -o /dev/null -D - https://localhost:8443/ | grep -i "powered-by"

# Expected: No X-Powered-By header present
```

### Test Server Header Customization
```bash
# The Server header of the backend, with its name and version, is replaced
curl -k -s -o /dev/null -D - https://localhost:8443/ | grep -i "server:"

# Expected: server: Aenebris
```

## Test 4: Performance

### Test Connection Reuse
```bash
# One curl, three requests on the same connection
curl -k -s -o /dev/null -o /dev/null -o /dev/null \
  -w "Time: %{time_total}s, new connections: %{num_connects}\n" \
  https://localhost:8443/ https://localhost:8443/ https://localhost:8443/

# Expected: only the first line reports a new connection, and it takes the
# longest because of the handshake
```

### Test Concurrent Connections
```bash
# Benchmark with multiple concurrent connections
# Using 'hey' tool (install: go install github.com/rakyll/hey@latest)
hey -n 1000 -c 10 -disable-keepalive https://localhost:8443/

# Or using Apache Bench:
ab -n 1000 -c 10 -k https://localhost:8443/

# Expected: Should handle concurrent requests without errors
```

## Test 5: Error Handling

Each of these stops the proxy at startup.

### Test Invalid Certificate Path
Put a path that does not exist into `examples/config-https.yaml`:
```yaml
tls:
  cert: /nonexistent/cert.pem
  key: /nonexistent/key.pem
```

**Expected:**
```
ERROR: Failed to load TLS certificate
  CertFileNotFound "/nonexistent/cert.pem"
```

### Test Mismatched Cert/Key
Give `localhost.crt` the key of another certificate:
```yaml
tls:
  cert: examples/certs/localhost.crt
  key: examples/certs/default.key
```

**Expected:**
```
ERROR: Failed to load TLS certificate
  InvalidKey "examples/certs/default.key" "does not belong to examples/certs/localhost.crt"
```

### Test Unsupported Key Type
The TLS library signs with RSA, P-256, Ed25519 and Ed448 keys, and with no other elliptic curve. Generate a pair on P-384:
```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 \
  -keyout examples/certs/p384.key -out examples/certs/p384.crt -subj "/CN=localhost"
```
```yaml
tls:
  cert: examples/certs/p384.crt
  key: examples/certs/p384.key
```

**Expected:**
```
ERROR: Failed to load TLS certificate
  InvalidKey "examples/certs/p384.key" "is not an RSA, P-256, Ed25519 or Ed448 key"
```

These checks cover the default pair and every domain of an SNI listener as well.

### Test Missing SNI Default
Remove `default_cert` from `examples/config-sni.yaml`:

**Expected:**
```
ERROR: Invalid configuration
TLS configuration must specify either (cert + key) or (sni + default_cert + default_key)
```

## Success Criteria

- TLS 1.2 and TLS 1.3 work, TLS 1.0 and 1.1 are rejected
- HTTP redirects to the HTTPS port
- SNI picks the certificate, the host name picks the backend
- Strong ciphers only
- All security headers present, no `X-Powered-By`
- HTTP/2 negotiated via ALPN
- Clear error messages for misconfigurations

## SSL Labs Testing (Optional)

For production deployments, test with SSL Labs:

1. Deploy to public server with real domain
2. Visit https://www.ssllabs.com/ssltest/
3. Enter your domain
4. **Target: A+ rating**

Key requirements for A+:
- TLS 1.2 minimum
- Strong cipher suites
- HSTS with long max-age
- No vulnerabilities (BEAST, POODLE, Heartbleed, etc.)
- Perfect Forward Secrecy
