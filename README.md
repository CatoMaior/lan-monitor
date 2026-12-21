# lan-monitor

Counts internet download and upload traffic per device on your home LAN, using a single Linux box (like a Raspberry Pi) as the gateway. Runs in Docker with an HTTPS-only web dashboard and SQLite storage.

Only internet traffic is counted. Anything staying inside your LAN subnet, loopback, multicast, or broadcast is ignored.

## What it looks like

![LAN Traffic Monitor dashboard preview](docs/dashboard-preview.svg)

(Mockup with made-up devices and addresses. Click a device row to expand a plot of its traffic over the last `1h`, `6h`, `24h`, `7d`, `30d`, `90d`, or `All` recorded history.)

There is also a small terminal report if you just want numbers over SSH (`docker exec lan-monitor lan-report 30d`):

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

## How it works

```text
LAN device (gw = GATEWAY_IP) --> [eth0] Linux host (lan-monitor) --> [eth0] Router (192.168.1.1) --> Internet
```

The container creates its own `nftables` table (`table ip lan_monitor`) to masquerade forwarded traffic and count bytes per source/destination IP. It doesn't touch Docker's or Tailscale's firewall rules.

Every `POLL_INTERVAL` seconds (default 60), it writes the deltas into `/data/traffic.db` across three tables (`daily_usage`, `hourly_usage`, `minute_usage`) inside a single SQLite transaction. SQLite runs in WAL mode with `synchronous=FULL` so a sudden power cut won't corrupt committed polls, and old minute/hourly rows get pruned automatically once per hour. When the container stops cleanly, it flushes counters and truncates the WAL, but leaves `table ip lan_monitor` loaded so your LAN keeps working during restarts.

The web UI is plain Python stdlib HTML/JS/SVG over TLS 1.2+. No external CDNs, no npm build step. It works on desktop and collapses into stacked cards on a phone.

## Setup

You need a Linux host with a static IPv4 address on the LAN, `nftables` in the kernel, Docker, and Docker Compose. The host's own default gateway must stay pointed at your real router (never at itself).

### 1. Enable IPv4 forwarding and disable ICMP redirects

If `send_redirects` stays on, the kernel tells LAN devices to talk straight to your router and they bypass the counters.

```bash
sudo cp sysctl/99-lan-monitor.conf /etc/sysctl.d/99-lan-monitor.conf
# Add interface-specific lines if needed (e.g. eth0, wlan0)
sudo sysctl --system
```

Check that the kernel picked them up:

```bash
cat /proc/sys/net/ipv4/ip_forward               # 1
cat /proc/sys/net/ipv4/conf/all/send_redirects  # 0
cat /proc/sys/net/ipv4/conf/eth0/send_redirects # 0 (match LAN_IFACE)
```

### 2. Configure `.env` and set a password

```bash
cp .env.example .env
chmod 600 .env
./set-password.sh
# or pick a different username too:
./set-password.sh --user myuser
```

Edit `.env` for your network (`TZ`, `LAN_IFACE`, `LAN_SUBNET`, `GATEWAY_IP`, optional `TLS_EXTRA_SANS`, retention days). Don't wrap values in quotes if you're using `docker-compose` v1.

The container refuses to start unless `AUTH_PASSWORD_HASH` or `AUTH_PASSWORD` is set.

### 3. Build and start

```bash
docker-compose up -d --build
# or with Compose v2:
docker compose up -d --build
```

Check that it came up healthy:

```bash
docker ps --filter name=lan-monitor
docker exec lan-monitor python3 /app/lan_monitor.py healthcheck
```

When updating later, rebuild while the old container keeps running and recreate only the service (skip `docker-compose down` so `nftables` stays intact):

```bash
docker-compose build && docker-compose up -d --no-deps lan-monitor
```

### 4. Send LAN traffic through it

Test one device first by setting a static IP on it with its default gateway pointing at `GATEWAY_IP`. Once internet works and it shows up in the dashboard, change your router's (or Pi-hole's) DHCP Default Gateway to `GATEWAY_IP`. Devices switch over as their leases renew.

## Using it

Open `https://<GATEWAY_IP>:8443` and log in. If you haven't mounted your own cert, it generates a 10-year self-signed certificate on first boot (your browser will warn once).

- Top bar switches between `Today`, `7 Days`, `30 Days`, `This Month`, `Billing Month`, `All Time`, or a specific month (`YYYY-MM`).
- `Billing Month` lets you set whatever day your ISP resets your quota (`1` to `31`) and step back through previous cycles.
- Click the pencil icon next to a device to give it a custom name.
- Click a device row to open its usage plot. The buttons pick the **time duration** (`1h`, `6h`, `24h`, `7d`, `30d`, `90d`, `All`), and the bucket size adjusts automatically (`1m`, `5m`, `15m`, `1h`, `1d`, `1w`, or `1mo`). Empty buckets stay at zero so downtime shows up as gaps instead of vanishing.
- You can toggle Download/Upload in the legend, hover or tap bars for exact numbers, and open the collapsible table underneath if you want raw rows.
- The bars in the `Total` column are linear relative to the highest consumer in the selected period.
- `Refresh Now` flushes `nftables` counters immediately instead of waiting for the next poll. The page also refreshes every 60 seconds.

Fine-grained history (`1h`, `6h`, `24h`, `7d`) starts filling from the first poll after this version starts running.

## Behind a reverse proxy

If you want a nicer hostname like `https://traffic.lan`:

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

Leave `TRUST_PROXY=1` in `.env` so login rate limiting sees `X-Real-IP` instead of the proxy address.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `TZ` | `UTC` | Timezone for day/month rollovers and timestamps |
| `LAN_IFACE` | `eth0` | Interface attached to the LAN |
| `LAN_SUBNET` | `192.168.1.0/24` | Subnet to NAT and count |
| `GATEWAY_IP` | `192.168.1.4` | Static IPv4 address of this host on `LAN_IFACE` |
| `POLL_INTERVAL` | `60` | Seconds between counter flushes (min 5) |
| `MINUTE_RETENTION_DAYS` | `7` | Days to keep `minute_usage` rows |
| `HOURLY_RETENTION_DAYS` | `365` | Days to keep `hourly_usage` rows |
| `BILLING_START_DAY` | `1` | Initial billing cycle start day (1 to 31), editable in the UI |
| `WEB_HOST` | `0.0.0.0` | HTTPS bind address |
| `WEB_PORT` | `8443` | HTTPS port (plain HTTP is never served) |
| `DB_PATH` | `/data/traffic.db` | SQLite database path inside the container |
| `TLS_CERT_FILE` | `/data/certs/server.crt` | TLS cert path (auto-generated if missing) |
| `TLS_KEY_FILE` | `/data/certs/server.key` | TLS private key path (`0600`) |
| `TLS_EXTRA_SANS` | *(empty)* | Extra OpenSSL SANs, e.g. `DNS:traffic.lan` |
| `AUTH_USERNAME` | `admin` | Login username |
| `AUTH_PASSWORD_HASH` | *(required)* | PBKDF2-SHA256 hash from `lan-passwd` / `set-password.sh` |
| `AUTH_PASSWORD` | *(empty)* | Plaintext fallback (avoid if you can) |
| `SESSION_TTL` | `604800` | Session cookie lifetime in seconds (7 days) |
| `TRUST_PROXY` | `1` | Read `X-Real-IP` for login rate limiting |

## CLI

```bash
docker exec lan-monitor lan-report today
docker exec lan-monitor lan-report 7d
docker exec lan-monitor lan-report 30d
docker exec lan-monitor lan-report month
docker exec lan-monitor lan-report billing      # current cycle
docker exec lan-monitor lan-report billing:-1   # previous cycle
docker exec lan-monitor lan-report 2026-12
docker exec lan-monitor lan-report all

./set-password.sh                               # rotate password & revoke sessions
./set-password.sh --user myuser                 # also change username
./set-password.sh --no-restart                  # only edit .env

docker exec lan-monitor python3 /app/lan_monitor.py revoke-sessions
docker exec -it lan-monitor lan-passwd
docker exec lan-monitor python3 /app/lan_monitor.py healthcheck
docker exec lan-monitor python3 /app/lan_monitor.py cleanup
```

Passwords are hashed with PBKDF2-SHA256 (600k iterations). Session cookies are `HttpOnly`, `Secure`, `SameSite=Lax`, and stored hashed in SQLite. Don't commit `.env`, `data/`, `*.db*`, or TLS keys (`.gitignore` already excludes them).

## Caveats & rollback

- If the gateway box goes down, any device using it as its DHCP gateway loses internet until it comes back or you point DHCP back at your router.
- Packets go in and out of the same NIC twice ("router on a stick"), so peak throughput is roughly half your link speed (~450 to 500 Mbps on 1 Gbps Ethernet).
- Devices behind it sit behind double NAT. Normal browsing and streaming don't care; port forwarding from the router to other LAN hosts gets messy.

To undo everything:

1. Point your router's DHCP Default Gateway (and any static clients) back at your router.
2. Delete the `nftables` table and stop the container:
   ```bash
   docker exec lan-monitor python3 /app/lan_monitor.py cleanup
   docker-compose down
   ```
3. Remove `/etc/sysctl.d/99-lan-monitor.conf` if you don't want forwarding left on, then run `sudo sysctl --system`.

## License

MIT
