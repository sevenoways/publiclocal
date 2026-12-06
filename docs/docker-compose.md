# PublicLocal as a Docker Compose sidecar

Add one service to your `docker-compose.yml` and `docker compose up` gives your app a public HTTPS link. The sidecar is the normal client in the official image; it reaches your app over the Compose network by service name.

```yaml
services:
  app:
    build: .
    expose: ["3000"]

  publiclocal:
    image: ghcr.io/sevenoways/publiclocal:latest
    command: http --quiet app:3000
    depends_on: [app]
    environment:
      PUBLICLOCAL_PASSWORD: ${PREVIEW_PASSWORD:-}   # optional
      PUBLICLOCAL_ACCOUNT: ${PUBLICLOCAL_ACCOUNT:-} # optional: token from `publiclocal login`, for 7-day links
    volumes:
      - publiclocal:/root/.config/publiclocal         # keeps the same link across restarts

volumes:
  publiclocal:
```

Then:

```bash
docker compose up -d
docker compose logs -f publiclocal      # Forwarding https://k7xq2m.publiclocal.app -> app:3000
```

Notes:

- `app:3000` is the service name and the port the app listens on *inside* its container, not a published port.
- Any client flag works in `command`: `--host-header localhost`, `--allow-github @my-org`, `--verify stripe:...`, `--domain demo.example.com`, `--notify https://hooks.slack.com/...`.
- The volume keeps the link's claim, so a restart comes back with the same address until it expires.
- For your own server add `PUBLICLOCAL_SERVER: tunnel.example.com` and `PUBLICLOCAL_TOKEN`.
- The request inspector is off in the container by default; add `--inspect 0.0.0.0:4040` and publish port 4040 **only on a trusted network**, since it shows request bodies.
