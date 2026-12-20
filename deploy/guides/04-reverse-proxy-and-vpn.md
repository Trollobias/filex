# 04 — WireGuard VPN, Reverse Proxies, Cookies & TLS/HSTS/CSP

## Network & Trust Boundaries

`docker-compose.truenas.yml` binds `filex` to loopback (`127.0.0.1:5212`) on an internal bridge network (`filex-internal`) without a bundled Caddy container. Typical traffic paths:

1. **Direct WireGuard / Private LAN (deferred TLS):** Bind `FILEX_BIND_ADDR` to your WireGuard interface IP (or loopback via SSH/WG tunnel), set `FILEX_PUBLIC_URL=http://<private-ip>:5212`, and keep `FILEX_TRUSTED_PROXIES=loopback`.
2. **External TLS Reverse Proxy (Nginx / Traefik / HAProxy):** Proxy HTTPS traffic to `127.0.0.1:5212` (or join `filex-internal`), set `FILEX_PUBLIC_URL=https://files.example`, and add the proxy's exact IP/CIDR to `FILEX_TRUSTED_PROXIES` (e.g., `loopback,10.8.0.1/32`).

### Proxy Header & Cookie Rules
- `clientip.FromRequest` checks the socket peer IP first. `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` are **ignored** unless the peer IP matches `FILEX_TRUSTED_PROXIES` (never set `0.0.0.0/0`).
- Session cookies are always `HttpOnly` and `SameSite=Lax`. The `Secure` flag is enabled automatically when `r.TLS != nil`, `FILEX_PUBLIC_URL` starts with `https://`, or a trusted proxy sends `X-Forwarded-Proto: https`.
- Cross-site state-changing requests are checked against `FILEX_PUBLIC_URL` and `FILEX_CORS_ALLOWED_ORIGINS` via `Origin` and `Sec-Fetch-Site`.

---

## WireGuard WAN Upload Tuning

`filex` includes built-in resilience for high-latency or lossy WireGuard links:
- **Small-file micro-batching:** Groups small files into batches (≤25 files / ≤8 MiB) with bounded concurrency (`3`).
- **Chunked upload retry/backoff:** Retries failed chunks up to 8 times with exponential jittered backoff (500ms–30s).
- **Multipart cap:** Single multipart requests are capped at `256 MiB` (`HTTP 413 upload_too_large`); larger files use the chunked upload endpoint (`/u/{ticket}`).

---

## Staged HSTS & CSP Rollout (Reverse Proxy)

`filex` already strips `Server` and `X-Powered-By`, sets `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin`, and sends `Content-Security-Policy: frame-ancestors 'self'; frame-src 'self'`.

Once an external HTTPS reverse proxy is in place:
1. **Staged HSTS** (only after HTTPS works on all LAN and WireGuard clients; omit `preload` on private/internal domains):
   - Stage 1 (1 week): `Strict-Transport-Security: max-age=300`
   - Stage 2 (1 week+): `Strict-Transport-Security: max-age=2592000`
   - Stage 3 (steady): `Strict-Transport-Security: max-age=31536000; includeSubDomains`
2. **Staged CSP** (observe first with `Content-Security-Policy-Report-Only`, then switch to `Content-Security-Policy`):
   ```text
   default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' wss:; media-src 'self' blob:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; frame-src 'self'
   ```
   Add `'wasm-unsafe-eval'` only if an enabled previewer requires WebAssembly.
