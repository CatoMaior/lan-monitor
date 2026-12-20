# lan-monitor

Self-contained whole-LAN per-device internet traffic gateway and accounting dashboard running in Docker.

It uses an isolated `nftables` table (`table ip lan_monitor`) to handle NAT (`masquerade`) and count upload/download bytes for every device on your LAN (excluding local LAN traffic), persists daily/hourly/minute counters to SQLite hardened against sudden power loss, and serves an **HTTPS-only, login-protected** web dashboard with interactive per-device time-series plots and configurable **billing-month** filtering.

## What You See (Preview)

![LAN Traffic Monitor Dashboard Preview](docs/dashboard-preview.svg)

*(Anonymized mockup using sample devices and addresses. Clicking any device row expands an interactive inline SVG stacked bar chart with granularity pills, Download/Upload toggles, hover/touch tooltips, zero-filled outage gaps, and a collapsible breakdown table.)*

Terminal CLI output (`docker exec lan-monitor lan-report 30d`):

```text
LAN Traffic Report (30d: 2026-11-21 to 2026-12-20)
---------------------------------------------------------------------------------
NAME            IP            MAC                DOWNLOAD     UPLOAD      TOTAL
---------------------------------------------------------------------------------
Gateway (Pi)    192.168.1.4   -                  78.2 GiB   6.40 GiB   84.6 GiB
Workstation     192.168.1.20  02:00:5e:10:00:20  56.4 GiB   9.82 GiB   66.2 GiB
Living Room TV  192.168.1.31  02:00:5e:10:00:31  31.4 GiB   1.40 GiB   32.8 GiB
Laptop          192.168.1.42  02:00:5e:10:00:42  12.9 GiB   3.55 GiB   16.5 GiB
Phone           192.168.1.55  02:00:5e:10:00:55   5.70 GiB  1.23 GiB    6.93 GiB
---------------------------------------------------------------------------------
TOTAL                                           184.6 GiB  22.4 GiB   207.0 GiB
```

## Features

- **Per-device internet accounting** for the whole LAN plus the gateway host (and its Docker containers).
- **Interactive time-series plots:** click any device row to inspect a stacked **Download (RX)** / **Upload (TX)** bar chart across 7 granularities:
  - `1m` (last 60 minutes)
  - `5m` (last 6 hours)
  - `15m` (last 24 hours)
  - `1h` (last 24 hours for `Today`, 7 days otherwise)
  - `1d` (daily across the selected period)
  - `1w` (ISO weekly)
  - `1mo` (monthly)
- **Zero-filled continuous time axis:** downtime (e.g. from power outages) appears cleanly as 0-byte gaps rather than collapsing adjacent timestamps together.
- **Legend toggles, tooltips & breakdown table:** toggle Download/Upload series visibility, hover/touch any bar for exact bucket values, and expand the collapsible table of active (non-zero) buckets.
- **Linear relative-usage bars** in the **Total** column comparing every device against the top consumer in the active period.
- **No double-counting & no LAN pollution:** counts forwarded client traffic (`LAN_IFACE -> LAN_IFACE`) once and ignores local subnet, loopback, multicast, and broadcast traffic.
- **Power-outage-hardened SQLite storage:**
  - `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA wal_autocheckpoint=100`, and a startup `PRAGMA quick_check`.
  - Schema initialization runs once at startup (reducing SD card write amplification on read-only dashboard requests).
  - Atomic single-transaction flushes across `daily_usage`, `minute_usage`, `hourly_usage`, and `devices`.
  - Hourly retention pruning for `minute_usage` / `hourly_usage`, passive WAL checkpoint every 10 polls, and truncating WAL checkpoint on graceful shutdown.
  - Leaves `table ip lan_monitor` intact during container restarts so LAN internet access is not dropped.
- **Billing-month filtering:** set any cycle start day (`1–31`, saved in SQLite) and browse current or past billing cycles (`billing`, `billing:-1`, etc.), plus `Today`, `7 Days`, `30 Days`, `This Month`, calendar month (`YYYY-MM`), and `All Time`.
- **HTTPS-only:** auto-generates a 10-year self-signed TLS certificate (with SANs) on first boot if none is mounted, enforces TLS 1.2+, and never serves plain HTTP.
- **Authentication & security:** PBKDF2-SHA256 password hashing (600,000 iterations), HttpOnly/Secure/SameSite=Lax session cookies stored hashed in SQLite, login rate limiting, CSRF header enforcement on state-changing `POST` endpoints, security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), and fail-closed startup when credentials are missing.
- **Zero external dependencies:** Python 3 stdlib only; no CDN assets in the web UI.
- **CLI tools included:** `lan-report`, `lan-passwd`, `healthcheck`, `revoke-sessions`, and `cleanup`.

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
                                   ├─ SQLite (/data/traffic.db, WAL + synchronous=FULL)
                                   │    ├─ daily_usage
                                   │    ├─ hourly_usage (default 365d retention)
                                   │    └─ minute_usage (default 7d retention)
                                   └─ HTTPS Dashboard + API (:8443)
```

- Docker's and Tailscale's firewall rules are never modified; `lan-monitor` manages only `table ip lan_monitor`.
- On `SIGTERM`/`SIGINT`, counters are flushed and the WAL is truncated cleanly while `table ip lan_monitor` stays loaded so container updates/restarts do not drop LAN connectivity.

## How to Use It Properly

### 1. Give the gateway host a static IP pointing to your real router

The Linux host running `lan-monitor` (e.g. a Raspberry Pi) must have a **static IPv4 address** on your LAN (`GATEWAY_IP`, e.g. `192.168.1.4`), with its **own** default gateway set to your real ISP router (e.g. `192.168.1.1`). It must **never** use itself as its default gateway.

### 2. Enable IPv4 forwarding and disable ICMP redirects

If `send_redirects` is left enabled, the host tells LAN clients to talk directly to the router, bypassing accounting.

```bash
sudo cp sysctl/99-lan-monitor.conf /etc/sysctl.d/99-lan-monitor.conf
# Edit the file to add interface-specific lines if needed (e.g. eth0, wlan0)
sudo sysctl --system
```

Verify both values:

```bash
cat /proc/sys/net/ipv4/ip_forward                 # must be 1
cat /proc/sys/net/ipv4/conf/all/send_redirects    # must be 0
cat /proc/sys/net/ipv4/conf/eth0/send_redirects   # must be 0 (match LAN_IFACE)
```

### 3. Configure `.env` and set your password

```bash
cp .env.example .env
chmod 600 .env
./set-password.sh
# Optionally change the username too:
./set-password.sh --user myuser
```

Edit `.env` to match your network (`TZ`, `LAN_IFACE`, `LAN_SUBNET`, `GATEWAY_IP`, optional `TLS_EXTRA_SANS`, and retention settings `MINUTE_RETENTION_DAYS` / `HOURLY_RETENTION_DAYS`).

> **Note:** Do **not** wrap values in quotes in `.env` if you use `docker-compose` v1.

### 4. Build and start the container

```bash
docker-compose up -d --build
# (or with Compose v2: docker compose up -d --build)
```

Check health:

```bash
docker ps --filter name=lan-monitor
docker exec lan-monitor python3 /app/lan_monitor.py healthcheck
```

When upgrading later, rebuild while the existing container stays running and recreate only the service (do **not** run `docker-compose down` or `cleanup` unless rolling back):

```bash
docker-compose build && docker-compose up -d --no-deps lan-monitor
```

### 5. Route LAN devices through `GATEWAY_IP`

1. **Test on one device first:** give a single device a static IP, matching subnet mask (e.g. `255.255.255.0`), and set its **default gateway** to `GATEWAY_IP`. Confirm internet access works and the device appears in the dashboard.
2. **Switch the whole LAN:** in your router's (or Pi-hole's) DHCP settings, set the **Default Gateway** to `GATEWAY_IP`. Devices begin reporting through `lan-monitor` as they reconnect or renew their DHCP leases.

### 6. Use the dashboard

Open `https://<GATEWAY_IP>:8443` (accept the self-signed certificate warning, or expose it behind a reverse proxy) and sign in.

- **Period filters:** switch between `Today`, `7 Days`, `30 Days`, `This Month`, `Billing Month`, `All Time`, or a specific calendar month (`YYYY-MM`).
- **Billing cycle:** click `Billing Month` to set your cycle start day (`1–31`) and step through current/previous billing cycles.
- **Rename devices:** click the pencil icon (`✎`) next to a device name to assign a friendly label.
- **Time-series plots:** click any device row to expand its chart, switch granularity (`1m`, `5m`, `15m`, `1h`, `1d`, `1w`, `1mo`), toggle **Download** / **Upload**, hover/touch bars for exact values, and expand the breakdown table if needed.
- **Refresh Now:** forces an immediate counter flush from `nftables` to SQLite and reloads the view. (The dashboard also auto-refreshes every 60 seconds.)

> Fine-grained (`1m`, `5m`, `15m`, `1h`) data begins accumulating from the first poll after startup (`POLL_INTERVAL`, default 60s). Daily (`1d`, `1w`, `1mo`) history builds immediately from every poll.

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
| `MINUTE_RETENTION_DAYS` | `7` | Retention window (days) for `minute_usage` rows |
| `HOURLY_RETENTION_DAYS` | `365` | Retention window (days) for `hourly_usage` rows |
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
