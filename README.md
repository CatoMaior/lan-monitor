# lan-monitor

Self-contained whole-LAN per-device internet traffic gateway and accounting dashboard running in Docker.

It uses an isolated `nftables` table (`table ip lan_monitor`) to handle NAT (`masquerade`) and count upload/download bytes for every device on your LAN (excluding local LAN traffic), persists daily totals to SQLite, and serves an **HTTPS-only, login-protected** web dashboard with configurable **billing-month** filtering.

## Features

- **Per-device internet accounting** for the whole LAN plus the gateway host (and its Docker containers).
- **No double-counting & no LAN pollution:** counts forwarded client traffic (`LAN_IFACE -> LAN_IFACE`) once and ignores local subnet, loopback, multicast, and broadcast traffic.
- **Persistent SQLite storage:** counters flush periodically and on graceful shutdown, leaving the `nftables` table intact during container restarts.
- **Billing-month filtering:** set any cycle start day (`1–31`, saved in SQLite) and browse current or past billing cycles (`billing`, `billing:-1`, etc.), plus `Today`, `7 Days`, `30 Days`, `This Month`, calendar month (`YYYY-MM`), and `All Time`.
- **HTTPS-only:** auto-generates a 10-year self-signed TLS certificate (with SANs) on first boot if none is mounted, enforces TLS 1.2+, and never serves plain HTTP.
- **Authentication & security:** PBKDF2-SHA256 password hashing (600,000 iterations), HttpOnly/Secure/SameSite=Lax session cookies stored hashed in SQLite, login rate limiting, CSRF header enforcement on state-changing `POST` endpoints, security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), and fail-closed startup when credentials are missing.
- **Zero external dependencies:** Python 3 stdlib only; no CDN assets in the web UI.
- **CLI tools included:** `lan-report`, `lan-passwd`, `healthcheck`, and `cleanup`.

## How It Works

```text
LAN device (gw = GATEWAY_IP) ──► [eth0] Linux host (lan-monitor) ──► [eth0] Router (192.168.1.1) ──► Internet
                                   │
                                   ├─ net.ipv4.ip_forward = 1
                                   ├─ send_redirects = 0  (prevents ICMP redirect bypass)
                                   ├─ nftables table ip lan_monitor
                                   │    ├─ forward_acct: client_tx / client_rx (LAN↔WAN)
                                   │    ├─ input/output_acct: gateway host traffic
                                   │    └─ postrouting_nat: masquerade LAN → WAN
                                   ├─ SQLite (/data/traffic.db)
                                   └─ HTTPS Dashboard + API (:8443)
```

- Docker's and Tailscale's firewall rules are never modified; `lan-monitor` manages only `table ip lan_monitor`.
- On `SIGTERM`/`SIGINT`, counters are flushed to SQLite while `table ip lan_monitor` stays loaded so container updates/restarts do not drop LAN connectivity.

## Prerequisites

- Linux host with **static IPv4** on the LAN interface, `nftables` kernel support, Docker, and Docker Compose.
- Enable IPv4 forwarding and disable ICMP redirects on the host:

```bash
sudo cp sysctl/99-lan-monitor.conf /etc/sysctl.d/99-lan-monitor.conf
# Edit the file to add interface-specific lines if needed (e.g. eth0, wlan0)
sudo sysctl --system
```

Verify:

```bash
cat /proc/sys/net/ipv4/ip_forward                 # 1
cat /proc/sys/net/ipv4/conf/all/send_redirects    # 0
```

## Quick Start

1. **Create `.env` from the template:**

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

2. **Set your login password** (creates `.env` if missing, hashes the password with PBKDF2-SHA256, and sets `chmod 600`):

   ```bash
   ./set-password.sh
   # Optionally set a custom username too:
   ./set-password.sh --user myuser
   ```

   Then adjust `TZ`, `LAN_IFACE`, `LAN_SUBNET`, `GATEWAY_IP`, and optional `TLS_EXTRA_SANS` in `.env`.

   > **Note:** Do **not** wrap values in quotes in `.env` if you use `docker-compose` v1.

3. **Build and start:**

   ```bash
   docker-compose up -d --build
   ```

   (Or `docker compose up -d --build` with Compose v2.)

4. **Check health and open the dashboard:**

   ```bash
   docker ps --filter name=lan-monitor
   ```

   Open `https://<GATEWAY_IP>:8443` (accept the self-signed certificate warning, or put it behind your reverse proxy) and sign in with `AUTH_USERNAME` and your password.

## Router Configuration

1. **Test on one device first:** give a single device a static IP, subnet mask (e.g. `255.255.255.0`), and set its **default gateway** to `GATEWAY_IP`. Confirm internet works and the device appears in the dashboard.
2. **Enable for the whole LAN:** in your router's DHCP settings, set the **Default Gateway** to `GATEWAY_IP`. Existing devices switch over as they reconnect or renew their DHCP leases.

> Make sure the gateway host itself has a **static** route pointing to your real router so it never uses itself as its default gateway.

## Reverse Proxy Example (Nginx)

To expose the dashboard at a friendly LAN hostname (e.g. `https://traffic.lan`):

```nginx
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name traffic.lan;

    ssl_certificate     /path/to/cert.crt;
    ssl_certificate_key /path/to/cert.key;

    location / {
        proxy_pass         https://192.168.1.4:8443;
        proxy_ssl_verify   off;
        proxy_http_version 1.1;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

Keep `TRUST_PROXY=1` in `.env` so login rate limiting tracks the real client IP via `X-Real-IP`.

## Configuration Reference

| Variable | Default | Description |
| --- | --- | --- |
| `TZ` | `UTC` | Timezone for daily/monthly rollover and timestamps |
| `LAN_IFACE` | `eth0` | Host interface connected to the LAN |
| `LAN_SUBNET` | `192.168.1.0/24` | CIDR subnet to NAT and meter |
| `GATEWAY_IP` | `192.168.1.4` | Static IPv4 address of the host on `LAN_IFACE` |
| `POLL_INTERVAL` | `60` | Seconds between counter flushes to SQLite (min `5`) |
| `BILLING_START_DAY` | `1` | Initial billing cycle start day (`1–31`); editable in UI |
| `WEB_HOST` | `0.0.0.0` | Bind address for HTTPS server |
| `WEB_PORT` | `8443` | Listen port for HTTPS server |
| `DB_PATH` | `/data/traffic.db` | SQLite database file path inside container |
| `TLS_CERT_FILE` | `/data/certs/server.crt` | TLS certificate path (auto-generated if missing) |
| `TLS_KEY_FILE` | `/data/certs/server.key` | TLS private key path (`0600`) |
| `TLS_EXTRA_SANS` | *(empty)* | Extra OpenSSL SANs (e.g. `DNS:traffic.lan`) |
| `AUTH_USERNAME` | `admin` | Dashboard login username |
| `AUTH_PASSWORD_HASH` | *(required)* | PBKDF2-SHA256 hash generated by `lan-passwd` |
| `AUTH_PASSWORD` | *(empty)* | Optional plaintext fallback (not recommended) |
| `SESSION_TTL` | `604800` | Session cookie lifetime in seconds (default 7 days) |
| `TRUST_PROXY` | `1` | Use `X-Real-IP` header for login rate limiting |

## CLI Commands

```bash
# Print usage report in the terminal
docker exec lan-monitor lan-report today
docker exec lan-monitor lan-report 7d
docker exec lan-monitor lan-report 30d
docker exec lan-monitor lan-report month
docker exec lan-monitor lan-report billing      # current billing cycle
docker exec lan-monitor lan-report billing:-1   # previous billing cycle
docker exec lan-monitor lan-report 2026-12      # specific calendar month
docker exec lan-monitor lan-report all

# Set or rotate the login password (updates .env, revokes sessions, reloads container)
./set-password.sh
./set-password.sh --user myuser   # also change username
./set-password.sh --no-restart    # update .env only

# Revoke all active web sessions immediately
docker exec lan-monitor python3 /app/lan_monitor.py revoke-sessions

# Or generate a hash manually without modifying .env
docker exec -it lan-monitor lan-passwd

# Run container healthcheck manually
docker exec lan-monitor python3 /app/lan_monitor.py healthcheck

# Remove the nftables NAT/accounting table
docker exec lan-monitor python3 /app/lan_monitor.py cleanup
```

## Security & Secrets

- Never commit `.env`, `data/`, SQLite databases (`*.db*`), or TLS private keys (`*.key`, `*.pem`, `*.crt`). They are all excluded in `.gitignore`.
- The container **refuses to start** if neither `AUTH_PASSWORD_HASH` nor `AUTH_PASSWORD` is configured.
- To rotate credentials: run `./set-password.sh` (updates `.env`, revokes all active sessions, and reloads the container).
- To use your own certificate (e.g. Let's Encrypt or a local CA), mount or copy it to `TLS_CERT_FILE` and `TLS_KEY_FILE` and restart the container.

## Trade-offs & Rollback

- **Single point of failure:** If this host powers off or crashes, DHCP clients using it as their gateway lose internet until it returns or you revert the router DHCP gateway.
- **Throughput:** "Router-on-a-stick" sends each packet in and out of the same NIC twice, roughly halving peak link throughput (e.g. ~450–500 Mbps on a 1 Gbps NIC).
- **Double NAT:** Normal browsing and streaming work fine; router-level port forwarding to other LAN devices won't apply cleanly while routed through this host.

To roll back:
1. Revert your router's DHCP Default Gateway (and any static devices) back to your router IP.
2. Clean up `nftables` and stop the container:
   ```bash
   docker exec lan-monitor python3 /app/lan_monitor.py cleanup
   docker-compose down
   ```
3. Optionally remove `/etc/sysctl.d/99-lan-monitor.conf` and run `sudo sysctl --system`.

## License

MIT
