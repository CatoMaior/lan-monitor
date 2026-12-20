FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    nftables \
    iproute2 \
    openssl \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY lan_monitor.py /app/lan_monitor.py

RUN printf "#!/bin/sh\nexec python3 /app/lan_monitor.py report \"\$@\"\n" > /usr/local/bin/lan-report \
    && printf "#!/bin/sh\nexec python3 /app/lan_monitor.py hash-password \"\$@\"\n" > /usr/local/bin/lan-passwd \
    && chmod +x /usr/local/bin/lan-report /usr/local/bin/lan-passwd /app/lan_monitor.py

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "/app/lan_monitor.py", "healthcheck"]

CMD ["python3", "-u", "/app/lan_monitor.py"]
