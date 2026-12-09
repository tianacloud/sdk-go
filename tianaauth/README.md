# tianaauth

Offline Ed25519 verification middleware for Tiana Functions serving Cloudflare-hosted Web apps with built-in Tiana Login (`/_tiana/auth/*`).

## Usage

```go
authHandler, err := tianaauth.RequireUser(webID, myRouter)
if err != nil {
    log.Fatal(err)
}
```

Inside any handler:

```go
userID := tianaauth.PrincipalID(r.Context())
```

The middleware checks `__Host-app_session` cookies first and falls back to the `X-App-Session` header, verifying signatures offline against `/etc/tiana/cf-web-auth-keys.json` (or `TIANA_CF_WEB_AUTH_KEYS_FILE` in local development).
