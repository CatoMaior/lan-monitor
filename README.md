# lan-monitor

Per-device internet traffic monitor for a LAN. Built because my router couldn't provide per-device traffic stats. It runs in Docker on a Linux host (e.g. a Raspberry Pi) acting as the default gateway for your network, counts non-local IPv4 traffic via `nftables`, stores totals in SQLite, and serves an HTTPS dashboard.

![Dashboard](docs/dashboard-preview.svg)

```text
$ docker exec lan-monitor lan-report 30d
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

## Architecture

LAN clients route through the host IP (`GATEWAY_IP`) instead of directly to the router. The container manages an isolated `nftables` table (`table ip lan_monitor`) for masquerade NAT and per-IP byte counters, excluding traffic to the local subnet, loopback, multicast, and broadcast ranges. Docker and Tailscale rules are left untouched.

A single Python 3 stdlib process flushes counter deltas to `/data/traffic.db` every `POLL_INTERVAL` seconds in one transaction across `daily_usage`, `hourly_usage`, and `minute_usage`. SQLite runs in WAL mode with `synchronous=FULL` to survive sudden power loss, prunes expired minute/hourly rows once per hour, and runs a truncating checkpoint on clean shutdown. On container stop, `table ip lan_monitor` stays loaded so LAN connectivity does not drop during updates.

## Setup

Requirements: Linux host with a static IPv4 address on the LAN, `nftables`, Docker, and Docker Compose. Keep the host's own default gateway pointed at your real router.

1. Enable IPv4 forwarding and disable ICMP redirects (otherwise the kernel tells clients to bypass the host):

   ```bash
   sudo cp sysctl/99-lan-monitor.conf /etc/sysctl.d/99-lan-monitor.conf
   # add interface-specific lines if needed (e.g. eth0, wlan0)
   sudo sysctl --system
   ```

   Verify:

   ```bash
   cat /proc/sys/net/ipv4/ip_forward               # 1
   cat /proc/sys/net/ipv4/conf/all/send_redirects  # 0
   cat /proc/sys/net/ipv4/conf/eth0/send_redirects # 0 (match LAN_IFACE)
   ```

2. Create `.env` and set login credentials (do not quote values if using `docker-compose` v1):

   ```bash
   cp .env.example .env
   chmod 600 .env
   ./set-password.sh
   # optional: ./set-password.sh --user myuser
   ```

   Adjust `TZ`, `LAN_IFACE`, `LAN_SUBNET`, `GATEWAY_IP`, and any retention or TLS options in `.env`. The container will not start without `AUTH_PASSWORD_HASH` or `AUTH_PASSWORD`.

3. Build and start:

   ```bash
   docker-compose up -d --build
   # or: docker compose up -d --build
   ```

   To upgrade later without dropping `nftables`:

   ```bash
   docker-compose build && docker-compose up -d --no-deps lan-monitor
   ```

4. Test on one device by setting its default gateway to `GATEWAY_IP`. Once it has internet access and appears in the dashboard, change your router's (or Pi-hole's) DHCP default gateway to `GATEWAY_IP`.

## Usage

Open `https://<GATEWAY_IP>:8443` and log in (a self-signed TLS cert is generated on first boot if none is mounted).

The dashboard filters by `Today`, `7 Days`, `30 Days`, `This Month`, `Billing Month` (configurable cycle start day `1`–`31`), `All Time`, or a specific `YYYY-MM`. Clicking a device row expands a stacked RX/TX plot over `1h`, `6h`, `24h`, `7d`, `30d`, `90d`, or `All` with automatic bucket sizing (`1m` to `1mo`) and zero-filled gaps for downtime. `Refresh Now` flushes counters immediately; the page otherwise refreshes every 60 seconds.

Fine-grained (`1h`–`7d`) data accumulates from the first poll after startup.

## Nginx reverse proxy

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

Keep `TRUST_PROXY=1` in `.env` so login rate limiting uses `X-Real-IP`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `TZ` | `UTC` | Timezone for rollovers and timestamps |
| `LAN_IFACE` | `eth0` | LAN interface |
| `LAN_SUBNET` | `192.168.1.0/24` | Subnet to NAT and meter |
| `GATEWAY_IP` | `192.168.1.4` | Host static IPv4 on `LAN_IFACE` |
| `POLL_INTERVAL` | `60` | Counter flush interval in seconds (min `5`) |
| `MINUTE_RETENTION_DAYS` | `7` | Retention for `minute_usage` |
| `HOURLY_RETENTION_DAYS` | `365` | Retention for `hourly_usage` |
| `BILLING_START_DAY` | `1` | Initial billing cycle day (`1`–`31`) |
| `WEB_HOST` | `0.0.0.0` | HTTPS bind address |
| `WEB_PORT` | `8443` | HTTPS port |
| `DB_PATH` | `/data/traffic.db` | SQLite path inside the container |
| `TLS_CERT_FILE` | `/data/certs/server.crt` | TLS certificate path |
| `TLS_KEY_FILE` | `/data/certs/server.key` | TLS private key path (`0600`) |
| `TLS_EXTRA_SANS` | *(empty)* | Extra cert SANs, e.g. `DNS:traffic.lan` |
| `AUTH_USERNAME` | `admin` | Login username |
| `AUTH_PASSWORD_HASH` | *(required)* | PBKDF2-SHA256 hash (`lan-passwd` / `set-password.sh`) |
| `AUTH_PASSWORD` | *(empty)* | Plaintext fallback |
| `SESSION_TTL` | `604800` | Session TTL in seconds (7 days) |
| `TRUST_PROXY` | `1` | Read `X-Real-IP` for login rate limiting |

## CLI

```bash
docker exec lan-monitor lan-report [today|7d|30d|month|billing|billing:-1|YYYY-MM|all]
docker exec lan-monitor python3 /app/lan_monitor.py healthcheck
docker exec lan-monitor python3 /app/lan_monitor.py revoke-sessions
docker exec lan-monitor python3 /app/lan_monitor.py cleanup
docker exec -it lan-monitor lan-passwd

./set-password.sh [--user NAME] [--no-restart]
```

## Caveats & rollback

- Single point of failure: if the gateway host goes down, DHCP clients pointing to it lose internet.
- Router-on-a-stick halves peak single-NIC throughput (~450–500 Mbps on 1 Gbps).
- Clients sit behind double NAT, which breaks router-level port forwarding to other LAN devices.

To revert: point router DHCP back to the router IP, then run:

```bash
docker exec lan-monitor python3 /app/lan_monitor.py cleanup
docker-compose down
```

Remove `/etc/sysctl.d/99-lan-monitor.conf` and run `sudo sysctl --system` if you want to disable forwarding.
