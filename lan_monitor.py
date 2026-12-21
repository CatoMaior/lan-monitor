#!/usr/bin/env python3
"""Whole-LAN per-device internet traffic gateway & accounting monitor."""

import calendar
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LAN_IFACE = os.environ.get("LAN_IFACE", "eth0")
LAN_SUBNET = os.environ.get("LAN_SUBNET", "192.168.1.0/24")
GATEWAY_IP = os.environ.get("GATEWAY_IP") or os.environ.get("PI_IP", "192.168.1.4")
POLL_INTERVAL = max(5, int(os.environ.get("POLL_INTERVAL", "60")))
WEB_HOST = os.environ.get("WEB_HOST", "0.0.0.0")
WEB_PORT = int(os.environ.get("WEB_PORT", "8443"))
DB_PATH = os.environ.get("DB_PATH", "/data/traffic.db")
TLS_CERT_FILE = os.environ.get("TLS_CERT_FILE", "/data/certs/server.crt")
TLS_KEY_FILE = os.environ.get("TLS_KEY_FILE", "/data/certs/server.key")
TLS_EXTRA_SANS = os.environ.get("TLS_EXTRA_SANS", "")
AUTH_USERNAME = os.environ.get("AUTH_USERNAME", "admin")
AUTH_PASSWORD_HASH = os.environ.get("AUTH_PASSWORD_HASH", "").strip()
AUTH_PASSWORD = os.environ.get("AUTH_PASSWORD", "")
SESSION_TTL = max(60, int(os.environ.get("SESSION_TTL", "604800")))
TRUST_PROXY = os.environ.get("TRUST_PROXY", "1").strip().lower() in ("1", "true", "yes", "on")
DEFAULT_BILLING_START_DAY = max(1, min(31, int(os.environ.get("BILLING_START_DAY", "1"))))
MINUTE_RETENTION_DAYS = max(1, int(os.environ.get("MINUTE_RETENTION_DAYS", "7")))
HOURLY_RETENTION_DAYS = max(1, int(os.environ.get("HOURLY_RETENTION_DAYS", "365")))
VALID_RANGES = ("1h", "6h", "24h", "7d", "30d", "90d", "all")
LEGACY_GRANULARITY_TO_RANGE = {
    "1m": "1h",
    "5m": "6h",
    "15m": "24h",
    "1h": "7d",
    "1d": "30d",
    "1w": "90d",
    "1mo": "all",
}

NFT_TABLE = "lan_monitor"
SESSION_COOKIE = "lan_monitor_session"
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
BILLING_RE = re.compile(r"^billing(?::(-?\d+))?$")
PBKDF2_ITERATIONS = 600000
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_SECONDS = 300

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
}

LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in — LAN Traffic Monitor</title>
<style>
  :root {
    --bg: #f5f7fa;
    --card: #ffffff;
    --text: #1b2430;
    --muted: #5d6b7a;
    --border: #dfe5ec;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --danger: #dc2626;
    --danger-bg: #fef2f2;
    --input-bg: #ffffff;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f141b;
      --card: #171e28;
      --text: #e6edf3;
      --muted: #8b9bb0;
      --border: #2a3442;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --danger: #f87171;
      --danger-bg: #2a1414;
      --input-bg: #0f141b;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  .card {
    width: 100%;
    max-width: 380px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 28px 26px;
  }
  h1 { margin: 0 0 6px; font-size: 1.35rem; font-weight: 650; }
  p.sub { margin: 0 0 22px; color: var(--muted); font-size: 0.9rem; }
  label { display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 6px; }
  input {
    width: 100%;
    padding: 10px 12px;
    margin-bottom: 14px;
    font-size: 16px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--input-bg);
    color: var(--text);
  }
  input:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
  button {
    width: 100%;
    min-height: 44px;
    padding: 10px 14px;
    border: none;
    border-radius: 6px;
    background: var(--accent);
    color: #fff;
    font-size: 1rem;
    font-weight: 600;
    cursor: pointer;
    margin-top: 4px;
  }
  button:hover { background: var(--accent-hover); }
  button:disabled { opacity: 0.6; cursor: not-allowed; }
  .error {
    display: none;
    margin-bottom: 14px;
    padding: 9px 11px;
    border-radius: 6px;
    background: var(--danger-bg);
    color: var(--danger);
    font-size: 0.86rem;
    border: 1px solid var(--danger);
  }
</style>
</head>
<body>
<form class="card" id="loginForm">
  <h1>LAN Traffic Monitor</h1>
  <p class="sub">Sign in to view network usage</p>
  <div class="error" id="errBox"></div>
  <label for="username">Username</label>
  <input id="username" name="username" type="text" autocomplete="username" required autofocus>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit" id="submitBtn">Sign in</button>
</form>
<script>
document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("submitBtn");
  const errBox = document.getElementById("errBox");
  errBox.style.display = "none";
  btn.disabled = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("username").value,
        password: document.getElementById("password").value
      })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      window.location.href = "/";
      return;
    }
    errBox.textContent = data.error || "Sign in failed";
    errBox.style.display = "block";
  } catch (err) {
    errBox.textContent = "Network error while signing in";
    errBox.style.display = "block";
  } finally {
    btn.disabled = false;
  }
});
</script>
</body>
</html>
"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LAN Traffic Monitor</title>
<style>
  :root {
    --bg: #f5f7fa;
    --card: #ffffff;
    --text: #1b2430;
    --muted: #5d6b7a;
    --border: #dfe5ec;
    --accent: #2563eb;
    --accent-soft: #eff6ff;
    --rx: #059669;
    --tx: #d97706;
    --hover: #f0f4f9;
    --row-alt: #fafbfd;
    --bar-bg: #e5eaf1;
    --input-bg: #ffffff;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f141b;
      --card: #171e28;
      --text: #e6edf3;
      --muted: #8b9bb0;
      --border: #2a3442;
      --accent: #58a6ff;
      --accent-soft: #1a2738;
      --rx: #3fb950;
      --tx: #f0a83e;
      --hover: #1e2835;
      --row-alt: #141a23;
      --bar-bg: #26303d;
      --input-bg: #0f141b;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .container { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }
  h1 { margin: 0; font-size: 1.4rem; font-weight: 650; }
  .subtitle { color: var(--muted); font-size: 0.88rem; margin-top: 2px; }
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  button, select, input[type="number"] {
    background: var(--card);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 11px;
    font-size: 0.88rem;
  }
  button, select { cursor: pointer; }
  button:hover:not(:disabled), select:hover { background: var(--hover); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.active {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }
  .billing-bar {
    display: none;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 14px;
    font-size: 0.88rem;
  }
  .billing-bar.show { display: flex; }
  .billing-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .billing-bar input[type="number"] {
    width: 66px;
    padding: 5px 8px;
    background: var(--input-bg);
  }
  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .stat {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .stat-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .stat-value { font-size: 1.25rem; font-weight: 650; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .rx { color: var(--rx); }
  .tx { color: var(--tx); }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }
  th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap; }
  th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  tbody tr.device-row { cursor: pointer; }
  tbody tr.device-row:nth-child(even) { background: var(--row-alt); }
  tbody tr.device-row:hover { background: var(--hover); }
  tbody tr.detail-row { background: var(--accent-soft); }
  tbody tr.detail-row td { padding: 12px 16px; }
  tfoot td { font-weight: 650; border-bottom: none; background: var(--row-alt); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
  .muted { color: var(--muted); font-size: 0.85rem; }
  .name-cell { display: flex; align-items: center; gap: 6px; }
  .edit-btn {
    border: none;
    background: transparent;
    color: var(--muted);
    padding: 2px 5px;
    font-size: 0.82rem;
    border-radius: 4px;
  }
  .edit-btn:hover { background: var(--border); color: var(--text); }
  .bar-wrap { width: 90px; height: 6px; background: var(--bar-bg); border-radius: 3px; overflow: hidden; display: inline-block; vertical-align: middle; margin-left: 8px; }
  .bar-fill { display: block; height: 100%; background: var(--accent); }
  .daily-table { width: 100%; max-width: 680px; border-collapse: collapse; font-size: 0.84rem; }
  .daily-table th, .daily-table td { padding: 5px 8px; border-bottom: 1px solid var(--border); }
  .daily-table tr:last-child td { border-bottom: none; }
  .detail-panel { display: flex; flex-direction: column; gap: 10px; }
  .detail-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
  .detail-title { font-weight: 600; font-size: 0.92rem; }
  .detail-sub { font-size: 0.8rem; color: var(--muted); }
  .gran-group { display: flex; flex-wrap: wrap; gap: 4px; }
  .gran-btn { padding: 4px 8px; font-size: 0.78rem; border-radius: 5px; }
  .legend-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; font-size: 0.82rem; }
  .legend-toggles { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .legend-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    font-size: 0.78rem;
    border-radius: 999px;
    background: var(--card);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .legend-btn.off { opacity: 0.45; }
  .swatch { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
  .swatch.rx { background: var(--rx); }
  .swatch.tx { background: var(--tx); }
  .chart-box {
    position: relative;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 10px 6px;
    overflow: hidden;
  }
  .chart-svg { width: 100%; height: 220px; display: block; touch-action: pan-y; }
  .chart-grid { stroke: var(--border); stroke-width: 1; stroke-dasharray: 2,3; }
  .chart-axis { fill: var(--muted); font-size: 10.5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .chart-bar-rx { fill: var(--rx); }
  .chart-bar-tx { fill: var(--tx); }
  .chart-hover-col { fill: var(--accent); opacity: 0.12; pointer-events: none; }
  .chart-tooltip {
    position: absolute;
    pointer-events: none;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 9px;
    font-size: 0.78rem;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.15);
    z-index: 5;
    white-space: nowrap;
    display: none;
  }
  .chart-empty {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--muted);
    font-size: 0.85rem;
    pointer-events: none;
  }
  .detail-breakdown summary { cursor: pointer; font-size: 0.82rem; color: var(--muted); user-select: none; }
  .detail-breakdown[open] summary { margin-bottom: 6px; color: var(--text); }
  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .period-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 14px;
  }
  .row-chevron {
    margin-left: auto;
    color: var(--muted);
    font-size: 1.05rem;
    line-height: 1;
    transition: transform 0.15s ease;
    display: none;
  }
  tr.device-row.expanded .row-chevron { transform: rotate(90deg); color: var(--accent); }
  .detail-breakdown-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
  .status { font-size: 0.82rem; color: var(--muted); margin-top: 10px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  .empty { text-align: center; padding: 28px; color: var(--muted); }
  .saved-msg { color: var(--rx); font-size: 0.82rem; }
  @media (max-width: 720px) {
    body { padding: 12px; }
    header { align-items: flex-start; gap: 8px; margin-bottom: 10px; }
    h1 { font-size: 1.2rem; }
    .subtitle { font-size: 0.8rem; }
    .header-actions button { padding: 7px 10px; font-size: 0.82rem; min-height: 36px; }
    .period-bar {
      flex-wrap: nowrap;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
      scrollbar-width: none;
      padding-bottom: 4px;
      margin: 0 -12px 12px;
      padding-left: 12px;
      padding-right: 12px;
    }
    .period-bar::-webkit-scrollbar { display: none; }
    .period-bar button, .period-bar select {
      flex: 0 0 auto;
      white-space: nowrap;
      min-height: 36px;
      padding: 6px 12px;
      font-size: 0.84rem;
    }
    .billing-bar { padding: 10px 12px; gap: 8px; }
    .billing-group { width: 100%; justify-content: space-between; }
    .billing-bar input[type="number"] { font-size: 16px; min-height: 36px; }
    .summary {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
      margin-bottom: 12px;
    }
    .stat { padding: 10px 12px; }
    .stat-label { font-size: 0.7rem; }
    .stat-value { font-size: 1.08rem; }
    .card {
      background: transparent;
      border: none;
      border-radius: 0;
      overflow: visible;
    }
    table, tbody, tfoot { display: block; width: 100%; }
    thead { display: none; }
    tbody tr.device-row {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 6px 8px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      margin-bottom: 8px;
    }
    tbody tr.device-row:nth-child(even) { background: var(--card); }
    tbody tr.device-row.expanded {
      border-bottom-left-radius: 0;
      border-bottom-right-radius: 0;
      border-bottom-color: transparent;
      margin-bottom: 0;
      background: var(--hover);
    }
    tbody tr.device-row td {
      display: block;
      padding: 0;
      border: none;
      text-align: left;
    }
    tbody tr.device-row td.col-name {
      grid-column: 1 / -1;
      margin-bottom: 0;
    }
    tbody tr.device-row td.col-name .name-cell {
      width: 100%;
      font-weight: 600;
      font-size: 0.96rem;
    }
    .row-chevron { display: inline-block; }
    .edit-btn { min-width: 30px; min-height: 30px; padding: 2px 6px; font-size: 0.9rem; }
    tbody tr.device-row td.col-ip {
      grid-column: 1 / 2;
      font-size: 0.78rem;
      color: var(--muted);
    }
    tbody tr.device-row td.col-mac {
      grid-column: 2 / -1;
      font-size: 0.75rem;
      text-align: right;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    tbody tr.device-row td.col-rx,
    tbody tr.device-row td.col-tx,
    tbody tr.device-row td.col-total {
      padding-top: 6px;
      border-top: 1px solid var(--border);
      text-align: left;
      font-size: 0.88rem;
      font-weight: 600;
    }
    tbody tr.device-row td.col-rx::before,
    tbody tr.device-row td.col-tx::before,
    tbody tr.device-row td.col-total::before {
      content: attr(data-label);
      display: block;
      font-size: 0.68rem;
      font-weight: 500;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 2px;
    }
    tbody tr.device-row td.col-total .bar-wrap {
      display: block;
      width: 100%;
      margin: 6px 0 0;
      height: 5px;
    }
    tbody tr.device-row td.col-seen {
      grid-column: 1 / -1;
      font-size: 0.72rem;
      color: var(--muted);
      margin-top: 2px;
    }
    tbody tr.device-row td.col-seen::before { content: "Last seen: "; }
    tbody tr.detail-row {
      display: block;
      border: 1px solid var(--border);
      border-top: none;
      border-radius: 0 0 10px 10px;
      margin-bottom: 8px;
    }
    tbody tr.detail-row td { display: block; padding: 12px; border: none; }
    tfoot tr {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 4px 8px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
    }
    tfoot td { display: block; padding: 0; border: none; background: transparent; text-align: left; }
    tfoot td.foot-label { grid-column: 1 / -1; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    tfoot td.num { text-align: left; font-size: 0.9rem; }
    tfoot td.foot-empty { display: none; }
    .gran-group { width: 100%; overflow-x: auto; flex-wrap: nowrap; -webkit-overflow-scrolling: touch; padding-bottom: 2px; }
    .gran-btn { flex: 0 0 auto; min-height: 34px; padding: 5px 10px; font-size: 0.82rem; }
    .chart-box { padding: 8px 6px 4px; }
    .chart-svg { height: 190px; }
    .chart-tooltip {
      left: 8px !important;
      right: 8px;
      top: 6px !important;
      white-space: normal;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px 10px;
      font-size: 0.74rem;
    }
    .chart-tooltip .tip-title { width: 100%; margin-bottom: 0 !important; }
    .chart-tooltip .tip-total { border-top: none !important; margin-top: 0 !important; padding-top: 0 !important; }
    .status { font-size: 0.76rem; flex-direction: column; gap: 4px; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>LAN Traffic Monitor</h1>
      <div class="subtitle" id="rangeLabel">Loading...</div>
    </div>
    <div class="header-actions">
      <button id="refreshBtn">Refresh Now</button>
      <button id="logoutBtn">Logout</button>
    </div>
  </header>

  <nav class="period-bar" aria-label="Time period">
    <button data-period="today">Today</button>
    <button data-period="7d">7 Days</button>
    <button data-period="30d" class="active">30 Days</button>
    <button data-period="month">This Month</button>
    <button data-period="billing">Billing Month</button>
    <button data-period="all">All Time</button>
    <select id="monthSelect" title="Select specific calendar month">
      <option value="">Month...</option>
    </select>
  </nav>

  <div class="billing-bar" id="billingBar">
    <div class="billing-group">
      <button id="billingPrev">&#9664; Prev</button>
      <button id="billingCurrent">Current</button>
      <button id="billingNext">Next &#9654;</button>
      <span class="muted" id="billingRangeHint"></span>
    </div>
    <div class="billing-group">
      <label for="billingDayInput">Cycle starts day:</label>
      <input type="number" id="billingDayInput" min="1" max="31" value="1">
      <button id="billingSaveBtn">Save</button>
      <span class="saved-msg" id="billingSavedMsg"></span>
    </div>
  </div>

  <section class="summary">
    <div class="stat">
      <div class="stat-label">Download (RX)</div>
      <div class="stat-value rx" id="sumRx">-</div>
    </div>
    <div class="stat">
      <div class="stat-label">Upload (TX)</div>
      <div class="stat-value tx" id="sumTx">-</div>
    </div>
    <div class="stat">
      <div class="stat-label">Total</div>
      <div class="stat-value" id="sumTotal">-</div>
    </div>
    <div class="stat">
      <div class="stat-label">Devices</div>
      <div class="stat-value" id="sumDevices">-</div>
    </div>
  </section>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Device</th>
          <th>IP</th>
          <th>MAC</th>
          <th class="num">Download</th>
          <th class="num">Upload</th>
          <th class="num">Total</th>
          <th>Last Seen</th>
        </tr>
      </thead>
      <tbody id="deviceBody">
        <tr><td colspan="7" class="empty">Loading...</td></tr>
      </tbody>
      <tfoot>
        <tr>
          <td colspan="3" class="foot-label">Total</td>
          <td class="num rx" id="footRx">-</td>
          <td class="num tx" id="footTx">-</td>
          <td class="num" id="footTotal">-</td>
          <td class="foot-empty"></td>
        </tr>
      </tfoot>
    </table>
  </div>

  <div class="status">
    <span>Click any device row for its usage chart &amp; breakdown. Local LAN traffic is excluded.</span>
    <span id="updatedAt"></span>
  </div>
</div>

<script>
let currentPeriod = "30d";
let billingOffset = 0;
let billingStartDay = 1;
let expandedIp = null;
let expandedLabel = "";
let expandedRange = null;
let chartSeries = { rx: true, tx: true };
let lastDeviceLabels = {};
const PLOT_RANGES = [
  { id: "1h", label: "1h" },
  { id: "6h", label: "6h" },
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
  { id: "30d", label: "30d" },
  { id: "90d", label: "90d" },
  { id: "all", label: "All" },
];

function effectivePlotRange() {
  if (expandedRange) return expandedRange;
  if (currentPeriod === "today") return "24h";
  if (currentPeriod === "7d") return "7d";
  if (currentPeriod === "all") return "all";
  return "30d";
}

function isBillingPeriod() {
  return currentPeriod === "billing" || currentPeriod.startsWith("billing:");
}

function fmtBytes(b) {
  b = Number(b || 0);
  if (b < 1024) return b + " B";
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = -1;
  do { b /= 1024; i++; } while (b >= 1024 && i < units.length - 1);
  return b.toFixed(b >= 100 ? 1 : 2) + " " + units[i];
}

function esc(s) {
  const d = document.createElement("div");
  d.textContent = s == null ? "" : String(s);
  return d.innerHTML;
}

async function apiFetch(url, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if ((options.method || "GET").toUpperCase() === "POST") {
    headers["X-Requested-With"] = "XMLHttpRequest";
  }
  const res = await fetch(url, Object.assign({}, options, { headers }));
  if (res.status === 401) {
    window.location.href = "/";
    throw new Error("Unauthorized");
  }
  return res;
}

function setActiveButtons() {
  document.querySelectorAll("button[data-period]").forEach(btn => {
    const p = btn.dataset.period;
    btn.classList.toggle("active", p === currentPeriod || (p === "billing" && isBillingPeriod()));
  });
  const sel = document.getElementById("monthSelect");
  sel.value = /^\d{4}-\d{2}$/.test(currentPeriod) ? currentPeriod : "";
  const bar = document.getElementById("billingBar");
  bar.classList.toggle("show", isBillingPeriod());
  document.getElementById("billingNext").disabled = billingOffset >= 0;
  document.getElementById("billingCurrent").disabled = billingOffset === 0;
}

async function loadMonths() {
  const res = await apiFetch("/api/months");
  const data = await res.json();
  const sel = document.getElementById("monthSelect");
  sel.innerHTML = '<option value="">Month...</option>';
  (data.months || []).forEach(m => {
    const opt = document.createElement("option");
    opt.value = m;
    opt.textContent = m;
    sel.appendChild(opt);
  });
  if (/^\d{4}-\d{2}$/.test(currentPeriod)) sel.value = currentPeriod;
}

async function loadSettings() {
  const res = await apiFetch("/api/settings");
  const data = await res.json();
  if (data.billing_start_day) {
    billingStartDay = Number(data.billing_start_day);
    document.getElementById("billingDayInput").value = billingStartDay;
  }
}

async function loadUsage() {
  setActiveButtons();
  const res = await apiFetch("/api/usage?period=" + encodeURIComponent(currentPeriod));
  const data = await res.json();

  if (data.billing_start_day) {
    billingStartDay = Number(data.billing_start_day);
    document.getElementById("billingDayInput").value = billingStartDay;
  }

  let label;
  if (isBillingPeriod()) {
    const tag = billingOffset === 0 ? "Current billing month" : `Billing month (${billingOffset})`;
    label = `${tag} (starts day ${billingStartDay}): ${data.start_date} to ${data.end_date}`;
    document.getElementById("billingRangeHint").textContent = `${data.start_date} to ${data.end_date}`;
  } else if (data.start_date && data.end_date) {
    label = `${data.period}: ${data.start_date} to ${data.end_date}`;
  } else {
    label = `${data.period}: all recorded data`;
  }
  document.getElementById("rangeLabel").textContent = label;

  const totals = data.totals || { rx_bytes: 0, tx_bytes: 0, total_bytes: 0 };
  document.getElementById("sumRx").textContent = fmtBytes(totals.rx_bytes);
  document.getElementById("sumTx").textContent = fmtBytes(totals.tx_bytes);
  document.getElementById("sumTotal").textContent = fmtBytes(totals.total_bytes);
  document.getElementById("sumDevices").textContent = (data.devices || []).length;
  document.getElementById("footRx").textContent = fmtBytes(totals.rx_bytes);
  document.getElementById("footTx").textContent = fmtBytes(totals.tx_bytes);
  document.getElementById("footTotal").textContent = fmtBytes(totals.total_bytes);
  document.getElementById("updatedAt").textContent = "Updated " + new Date().toLocaleTimeString();

  const tbody = document.getElementById("deviceBody");
  const devices = data.devices || [];
  if (!devices.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No traffic recorded for this period yet.</td></tr>';
    return;
  }

  const maxTotal = Math.max(1, ...devices.map(d => d.total_bytes || 0));
  lastDeviceLabels = {};
  tbody.innerHTML = "";
  for (const d of devices) {
    const label = d.display_name || d.ip;
    lastDeviceLabels[d.ip] = label;
    const pct = Math.max(1, Math.round((d.total_bytes / maxTotal) * 100));
    const tr = document.createElement("tr");
    tr.className = "device-row" + (expandedIp === d.ip ? " expanded" : "");
    tr.innerHTML = `
      <td class="col-name">
        <div class="name-cell">
          <span>${esc(label)}</span>
          <button class="edit-btn" title="Rename device" data-ip="${esc(d.ip)}" data-name="${esc(d.custom_name || "")}">&#9998;</button>
          <span class="row-chevron" aria-hidden="true">&#8250;</span>
        </div>
      </td>
      <td class="mono col-ip">${esc(d.ip)}</td>
      <td class="mono muted col-mac">${esc(d.mac || "-")}</td>
      <td class="num rx col-rx" data-label="Download">${fmtBytes(d.rx_bytes)}</td>
      <td class="num tx col-tx" data-label="Upload">${fmtBytes(d.tx_bytes)}</td>
      <td class="num col-total" data-label="Total">${fmtBytes(d.total_bytes)}<span class="bar-wrap"><span class="bar-fill" style="width:${pct}%"></span></span></td>
      <td class="muted col-seen">${esc(d.last_seen || "-")}</td>
    `;
    tr.addEventListener("click", (e) => {
      if (e.target.closest(".edit-btn")) return;
      toggleDaily(d.ip, tr);
    });
    const editBtn = tr.querySelector(".edit-btn");
    editBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const next = prompt(`Custom name for ${d.ip} (leave blank to clear):`, d.custom_name || "");
      if (next === null) return;
      await apiFetch("/api/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: d.ip, name: next })
      });
      await loadUsage();
    });
    tbody.appendChild(tr);

    if (expandedIp === d.ip) {
      await appendDailyRow(d.ip, tr);
    }
  }
}

function niceMax(v) {
  if (v <= 0) return 1024;
  const units = [1, 1024, 1024 ** 2, 1024 ** 3, 1024 ** 4, 1024 ** 5];
  let u = 1;
  for (const cand of units) {
    if (v >= cand) u = cand;
  }
  const scaled = v / u;
  const steps = [1, 2, 2.5, 4, 5, 8, 10, 20, 25, 50, 100, 200, 250, 500, 1024];
  for (const s of steps) {
    if (scaled <= s) return s * u;
  }
  return Math.ceil(scaled / 100) * 100 * u;
}

function fmtBytesShort(b) {
  b = Number(b || 0);
  if (b === 0) return "0";
  if (b < 1024) return Math.round(b) + " B";
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = -1;
  do { b /= 1024; i++; } while (b >= 1024 && i < units.length - 1);
  return (b >= 10 || Number.isInteger(b) ? b.toFixed(0) : b.toFixed(1)) + " " + units[i];
}

function renderTimeseriesChart(container, data) {
  const points = data.points || [];
  const width = Math.max(360, Math.min(1060, container.clientWidth ? container.clientWidth - 20 : 880));
  const height = 220;
  const padL = 62;
  const padR = 14;
  const padT = 14;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const vals = points.map(pt => (chartSeries.rx ? pt.rx_bytes : 0) + (chartSeries.tx ? pt.tx_bytes : 0));
  const rawMax = Math.max(0, ...vals);
  const yMax = niceMax(rawMax);
  const hasAny = rawMax > 0;

  const svgNS = "http://www.w3.org/2000/svg";
  const el = (tag, attrs = {}) => {
    const node = document.createElementNS(svgNS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  };

  const svg = el("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    preserveAspectRatio: "xMidYMid meet",
  });

  // Y gridlines & labels
  const yTicks = 4;
  for (let i = 0; i <= yTicks; i++) {
    const frac = i / yTicks;
    const y = padT + plotH - frac * plotH;
    svg.appendChild(el("line", { class: "chart-grid", x1: padL, y1: y, x2: width - padR, y2: y }));
    const txt = el("text", { class: "chart-axis", x: padL - 8, y: y + 3.5, "text-anchor": "end" });
    txt.textContent = fmtBytesShort(yMax * frac);
    svg.appendChild(txt);
  }

  const n = points.length || 1;
  const slotW = plotW / n;
  const barW = Math.max(1.5, Math.min(28, slotW * 0.72));

  // Bars
  for (let i = 0; i < points.length; i++) {
    const pt = points[i];
    const rx = chartSeries.rx ? pt.rx_bytes : 0;
    const tx = chartSeries.tx ? pt.tx_bytes : 0;
    const x = padL + i * slotW + (slotW - barW) / 2;
    let curY = padT + plotH;
    if (rx > 0) {
      const h = Math.max(1, (rx / yMax) * plotH);
      curY -= h;
      svg.appendChild(el("rect", { class: "chart-bar-rx", x, y: curY, width: barW, height: h, rx: 1 }));
    }
    if (tx > 0) {
      const h = Math.max(1, (tx / yMax) * plotH);
      curY -= h;
      svg.appendChild(el("rect", { class: "chart-bar-tx", x, y: curY, width: barW, height: h, rx: 1 }));
    }
  }

  // X ticks (non-overlapping)
  if (points.length > 0) {
    const maxSampleLen = Math.max(...points.map(p => (p.label || "").length), 4);
    const minLabelPx = maxSampleLen * 7.2 + 12;
    const maxTicks = Math.max(2, Math.floor(plotW / minLabelPx));
    const stepIdx = Math.max(1, Math.ceil(points.length / maxTicks));
    for (let i = 0; i < points.length; i += stepIdx) {
      const cx = padL + i * slotW + slotW / 2;
      const txt = el("text", { class: "chart-axis", x: cx, y: height - 10, "text-anchor": "middle" });
      txt.textContent = points[i].label;
      svg.appendChild(txt);
    }
    const lastIdx = points.length - 1;
    if (lastIdx % stepIdx !== 0 && (points.length - 1) - Math.floor(lastIdx / stepIdx) * stepIdx >= Math.ceil(stepIdx / 2)) {
      const cx = padL + lastIdx * slotW + slotW / 2;
      const txt = el("text", { class: "chart-axis", x: cx, y: height - 10, "text-anchor": "end" });
      txt.textContent = points[lastIdx].label;
      svg.appendChild(txt);
    }
  }

  // Hover highlight rect
  const hoverRect = el("rect", {
    class: "chart-hover-col",
    x: padL,
    y: padT,
    width: slotW,
    height: plotH,
    visibility: "hidden",
  });
  svg.appendChild(hoverRect);

  // Hit area
  const hit = el("rect", {
    x: padL,
    y: padT,
    width: plotW,
    height: plotH,
    fill: "transparent",
    style: "cursor:crosshair",
  });
  svg.appendChild(hit);

  container.innerHTML = "";
  container.appendChild(svg);

  const tooltip = document.createElement("div");
  tooltip.className = "chart-tooltip";
  container.appendChild(tooltip);

  if (!hasAny) {
    const empty = document.createElement("div");
    empty.className = "chart-empty";
    empty.textContent = "No traffic recorded in this time window.";
    container.appendChild(empty);
  }

  function showAt(clientX) {
    if (!points.length) return;
    const rect = svg.getBoundingClientRect();
    const scaleX = width / rect.width;
    const mx = (clientX - rect.left) * scaleX;
    let idx = Math.floor((mx - padL) / slotW);
    if (idx < 0 || idx >= points.length) {
      hideTip();
      return;
    }
    hoverRect.setAttribute("x", String(padL + idx * slotW));
    hoverRect.setAttribute("visibility", "visible");
    const pt = points[idx];
    const shownTotal = (chartSeries.rx ? pt.rx_bytes : 0) + (chartSeries.tx ? pt.tx_bytes : 0);
    tooltip.innerHTML = `
      <div class="tip-title mono" style="font-weight:600;margin-bottom:3px;">${esc(pt.tooltip || pt.label)}</div>
      <div><span class="rx">Down:</span> ${fmtBytes(pt.rx_bytes)}</div>
      <div><span class="tx">Up:</span> ${fmtBytes(pt.tx_bytes)}</div>
      <div class="tip-total" style="border-top:1px solid var(--border);margin-top:3px;padding-top:3px;font-weight:600;">Total: ${fmtBytes(shownTotal)}</div>
    `;
    tooltip.style.display = window.innerWidth <= 720 ? "flex" : "block";
    if (window.innerWidth > 720) {
      const boxRect = container.getBoundingClientRect();
      let left = clientX - boxRect.left + 12;
      const tipW = tooltip.offsetWidth || 160;
      if (left + tipW > boxRect.width - 8) {
        left = clientX - boxRect.left - tipW - 12;
      }
      tooltip.style.left = Math.max(8, left) + "px";
      tooltip.style.top = "12px";
    }
  }

  function hideTip() {
    hoverRect.setAttribute("visibility", "hidden");
    tooltip.style.display = "none";
  }

  hit.addEventListener("mousemove", (e) => showAt(e.clientX));
  hit.addEventListener("mouseleave", hideTip);
  hit.addEventListener("touchstart", (e) => {
    if (e.touches && e.touches[0]) showAt(e.touches[0].clientX);
  }, { passive: true });
  hit.addEventListener("touchmove", (e) => {
    if (e.touches && e.touches[0]) showAt(e.touches[0].clientX);
  }, { passive: true });
  hit.addEventListener("touchend", hideTip, { passive: true });
}

async function appendDailyRow(ip, afterTr) {
  const existing = document.querySelector("tr.detail-row");
  if (existing) existing.remove();
  const detailTr = document.createElement("tr");
  detailTr.className = "detail-row";
  const td = document.createElement("td");
  td.colSpan = 7;
  td.innerHTML = '<span class="muted">Loading usage chart...</span>';
  detailTr.appendChild(td);
  afterTr.after(detailTr);

  const range = effectivePlotRange();
  const res = await apiFetch(
    `/api/timeseries?ip=${encodeURIComponent(ip)}&range=${encodeURIComponent(range)}&period=${encodeURIComponent(currentPeriod)}`
  );
  if (expandedIp !== ip || !detailTr.isConnected) return;
  const data = await res.json();
  const points = data.points || [];
  const totals = data.totals || { rx_bytes: 0, tx_bytes: 0, total_bytes: 0 };
  const label = lastDeviceLabels[ip] || expandedLabel || ip;

  const panel = document.createElement("div");
  panel.className = "detail-panel";

  const header = document.createElement("div");
  header.className = "detail-header";
  header.innerHTML = `
    <div>
      <div class="detail-title">${esc(label)} <span class="mono muted">${esc(ip)}</span></div>
      <div class="detail-sub">${esc(data.range_label || "")}</div>
    </div>
  `;

  const rangeGroup = document.createElement("div");
  rangeGroup.className = "gran-group";
  for (const r of PLOT_RANGES) {
    const btn = document.createElement("button");
    btn.className = "gran-btn" + (data.range === r.id ? " active" : "");
    btn.textContent = r.label;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      expandedRange = r.id;
      appendDailyRow(ip, afterTr);
    });
    rangeGroup.appendChild(btn);
  }
  header.appendChild(rangeGroup);
  panel.appendChild(header);

  const legendRow = document.createElement("div");
  legendRow.className = "legend-row";
  const toggles = document.createElement("div");
  toggles.className = "legend-toggles";

  const rxBtn = document.createElement("button");
  rxBtn.className = "legend-btn" + (chartSeries.rx ? "" : " off");
  rxBtn.innerHTML = `<span class="swatch rx"></span>Download: <strong>${fmtBytes(totals.rx_bytes)}</strong>`;

  const txBtn = document.createElement("button");
  txBtn.className = "legend-btn" + (chartSeries.tx ? "" : " off");
  txBtn.innerHTML = `<span class="swatch tx"></span>Upload: <strong>${fmtBytes(totals.tx_bytes)}</strong>`;

  const totalSpan = document.createElement("span");
  totalSpan.className = "muted";
  totalSpan.innerHTML = `Total: <strong style="color:var(--text)">${fmtBytes(totals.total_bytes)}</strong>`;

  toggles.appendChild(rxBtn);
  toggles.appendChild(txBtn);
  legendRow.appendChild(toggles);
  legendRow.appendChild(totalSpan);
  panel.appendChild(legendRow);

  const chartBox = document.createElement("div");
  chartBox.className = "chart-box";
  panel.appendChild(chartBox);

  const nonZero = points.filter(pt => (pt.total_bytes || 0) > 0).slice().reverse();
  if (nonZero.length) {
    const details = document.createElement("details");
    details.className = "detail-breakdown";
    const summary = document.createElement("summary");
    summary.textContent = `Show breakdown table (${nonZero.length} active bucket${nonZero.length === 1 ? "" : "s"})`;
    details.appendChild(summary);
    let tbl = '<table class="daily-table"><thead><tr><th>Time / Date</th><th class="num">Download</th><th class="num">Upload</th><th class="num">Total</th></tr></thead><tbody>';
    for (const r of nonZero) {
      tbl += `<tr>
        <td class="mono">${esc(r.tooltip || r.label)}</td>
        <td class="num rx">${fmtBytes(r.rx_bytes)}</td>
        <td class="num tx">${fmtBytes(r.tx_bytes)}</td>
        <td class="num">${fmtBytes(r.total_bytes)}</td>
      </tr>`;
    }
    tbl += "</tbody></table>";
    const wrap = document.createElement("div");
    wrap.className = "detail-breakdown-wrap";
    wrap.innerHTML = tbl;
    details.appendChild(wrap);
    panel.appendChild(details);
  }

  td.innerHTML = "";
  td.appendChild(panel);
  lastChartState = { box: chartBox, data };
  renderTimeseriesChart(chartBox, data);

  rxBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    chartSeries.rx = !chartSeries.rx;
    rxBtn.classList.toggle("off", !chartSeries.rx);
    renderTimeseriesChart(chartBox, data);
  });
  txBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    chartSeries.tx = !chartSeries.tx;
    txBtn.classList.toggle("off", !chartSeries.tx);
    renderTimeseriesChart(chartBox, data);
  });
}

let lastChartState = null;
let resizeTimer = null;
window.addEventListener("resize", () => {
  if (!lastChartState || !lastChartState.box.isConnected) return;
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (lastChartState && lastChartState.box.isConnected) {
      renderTimeseriesChart(lastChartState.box, lastChartState.data);
    }
  }, 150);
});

async function toggleDaily(ip, tr) {
  document.querySelectorAll("tr.device-row.expanded").forEach(el => el.classList.remove("expanded"));
  if (expandedIp === ip) {
    expandedIp = null;
    lastChartState = null;
    const existing = document.querySelector("tr.detail-row");
    if (existing) existing.remove();
    return;
  }
  expandedIp = ip;
  expandedLabel = lastDeviceLabels[ip] || ip;
  tr.classList.add("expanded");
  await appendDailyRow(ip, tr);
}

document.querySelectorAll("button[data-period]").forEach(btn => {
  btn.addEventListener("click", () => {
    const p = btn.dataset.period;
    if (p === "billing") {
      currentPeriod = billingOffset === 0 ? "billing" : `billing:${billingOffset}`;
    } else {
      currentPeriod = p;
    }
    loadUsage();
  });
});

document.getElementById("billingPrev").addEventListener("click", () => {
  billingOffset = Math.max(-120, billingOffset - 1);
  currentPeriod = billingOffset === 0 ? "billing" : `billing:${billingOffset}`;
  loadUsage();
});

document.getElementById("billingCurrent").addEventListener("click", () => {
  billingOffset = 0;
  currentPeriod = "billing";
  loadUsage();
});

document.getElementById("billingNext").addEventListener("click", () => {
  if (billingOffset < 0) {
    billingOffset += 1;
    currentPeriod = billingOffset === 0 ? "billing" : `billing:${billingOffset}`;
    loadUsage();
  }
});

document.getElementById("billingSaveBtn").addEventListener("click", async () => {
  const input = document.getElementById("billingDayInput");
  const msg = document.getElementById("billingSavedMsg");
  const day = parseInt(input.value, 10);
  if (isNaN(day) || day < 1 || day > 31) {
    alert("Billing start day must be between 1 and 31.");
    return;
  }
  const res = await apiFetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ billing_start_day: day })
  });
  if (res.ok) {
    billingStartDay = day;
    billingOffset = 0;
    currentPeriod = "billing";
    msg.textContent = "Saved";
    setTimeout(() => { msg.textContent = ""; }, 2000);
    await loadUsage();
  }
});

document.getElementById("monthSelect").addEventListener("change", (e) => {
  if (e.target.value) {
    currentPeriod = e.target.value;
    loadUsage();
  }
});

document.getElementById("refreshBtn").addEventListener("click", async () => {
  const btn = document.getElementById("refreshBtn");
  btn.disabled = true;
  try {
    await apiFetch("/api/flush", { method: "POST" });
    await loadMonths();
    await loadUsage();
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("logoutBtn").addEventListener("click", async () => {
  await apiFetch("/api/logout", { method: "POST" });
  window.location.href = "/";
});

(async () => {
  try {
    await loadSettings();
    await loadMonths();
    await loadUsage();
  } catch (err) {
    console.error(err);
  }
})();
setInterval(() => { loadUsage().catch(() => {}); }, 60000);
</script>
</body>
</html>
"""


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def fmt_bytes(b: int) -> str:
    val = float(b)
    if val < 1024:
        return f"{int(val)} B"
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        val /= 1024.0
        if val < 1024.0:
            return f"{val:.2f} {unit}" if val < 100 else f"{val:.1f} {unit}"
    return f"{val:.1f} PiB"


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256:{iterations}:{salt.hex()}:{dk.hex()}"


def verify_password(password: str) -> bool:
    if AUTH_PASSWORD_HASH:
        sep = ":" if ":" in AUTH_PASSWORD_HASH else "$"
        parts = AUTH_PASSWORD_HASH.split(sep)
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        try:
            iterations = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected = bytes.fromhex(parts[3])
        except ValueError:
            return False
        if iterations < 10000:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    if AUTH_PASSWORD:
        return hmac.compare_digest(password.encode("utf-8"), AUTH_PASSWORD.encode("utf-8"))
    return False


def verify_credentials(username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username.encode("utf-8"), AUTH_USERNAME.encode("utf-8"))
    pw_ok = verify_password(password)
    return user_ok and pw_ok


def ensure_auth_configured() -> None:
    if not AUTH_PASSWORD_HASH and not AUTH_PASSWORD:
        log(
            "FATAL: Neither AUTH_PASSWORD_HASH nor AUTH_PASSWORD is set. "
            "Configure .env (generate a hash with `lan-passwd`) before starting."
        )
        sys.exit(1)
    if AUTH_PASSWORD_HASH:
        sep = ":" if ":" in AUTH_PASSWORD_HASH else "$"
        parts = AUTH_PASSWORD_HASH.split(sep)
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            log(
                "FATAL: AUTH_PASSWORD_HASH has invalid format. "
                "Expected pbkdf2_sha256:<iterations>:<salt_hex>:<hash_hex>."
            )
            sys.exit(1)


def ensure_tls_cert() -> None:
    cert_exists = os.path.isfile(TLS_CERT_FILE)
    key_exists = os.path.isfile(TLS_KEY_FILE)
    if cert_exists and key_exists:
        return
    os.makedirs(os.path.dirname(TLS_CERT_FILE) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(TLS_KEY_FILE) or ".", exist_ok=True)

    sans = ["DNS:localhost", "IP:127.0.0.1"]
    try:
        ipaddress.ip_address(GATEWAY_IP)
        gw_san = f"IP:{GATEWAY_IP}"
        if gw_san not in sans:
            sans.append(gw_san)
    except ValueError:
        pass
    for raw in TLS_EXTRA_SANS.split(","):
        entry = raw.strip()
        if entry and entry not in sans:
            sans.append(entry)

    log(f"Generating self-signed TLS certificate at {TLS_CERT_FILE} (SANs: {', '.join(sans)})...")
    proc = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-sha256", "-days", "3650", "-nodes",
            "-keyout", TLS_KEY_FILE,
            "-out", TLS_CERT_FILE,
            "-subj", "/CN=lan-monitor",
            "-addext", f"subjectAltName={','.join(sans)}",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl failed (rc={proc.returncode}): {proc.stderr.strip()}")
    os.chmod(TLS_KEY_FILE, 0o600)
    log(f"Generated self-signed TLS certificate and key (0600 {TLS_KEY_FILE}).")


def read_sysctl_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def check_host_sysctls() -> None:
    ip_fwd = read_sysctl_file("/proc/sys/net/ipv4/ip_forward")
    if ip_fwd != "1":
        log(f"WARNING: /proc/sys/net/ipv4/ip_forward is {ip_fwd!r} (expected '1').")
    send_redir = read_sysctl_file(f"/proc/sys/net/ipv4/conf/{LAN_IFACE}/send_redirects")
    if send_redir != "0":
        log(
            f"WARNING: /proc/sys/net/ipv4/conf/{LAN_IFACE}/send_redirects is "
            f"{send_redir!r} (expected '0'). Clients on {LAN_SUBNET} may bypass the gateway!"
        )
    log(f"Sysctl check: ip_forward={ip_fwd or '?'}, {LAN_IFACE}.send_redirects={send_redir or '?'}")


def build_ruleset() -> str:
    return f"""table ip {NFT_TABLE}
delete table ip {NFT_TABLE}
table ip {NFT_TABLE} {{
    set local_ignore {{
        type ipv4_addr
        flags interval
        elements = {{ {LAN_SUBNET}, 127.0.0.0/8, 224.0.0.0/4, 255.255.255.255 }}
    }}
    set client_tx {{
        type ipv4_addr
        size 512
        flags dynamic
        counter
    }}
    set client_rx {{
        type ipv4_addr
        size 512
        flags dynamic
        counter
    }}
    counter pi_tx {{}}
    counter pi_rx {{}}
    chain forward_acct {{
        type filter hook forward priority 10; policy accept;
        iifname "{LAN_IFACE}" oifname "{LAN_IFACE}" ip saddr {LAN_SUBNET} ip saddr != {GATEWAY_IP} ip daddr != @local_ignore update @client_tx {{ ip saddr counter }}
        iifname "{LAN_IFACE}" oifname "{LAN_IFACE}" ip daddr {LAN_SUBNET} ip daddr != {GATEWAY_IP} ip saddr != @local_ignore update @client_rx {{ ip daddr counter }}
        iifname != "{LAN_IFACE}" oifname "{LAN_IFACE}" ip daddr != @local_ignore counter name "pi_tx"
        iifname "{LAN_IFACE}" oifname != "{LAN_IFACE}" ip saddr != @local_ignore counter name "pi_rx"
    }}
    chain input_acct {{
        type filter hook input priority 10; policy accept;
        iifname "{LAN_IFACE}" ip saddr != @local_ignore counter name "pi_rx"
    }}
    chain output_acct {{
        type filter hook output priority 10; policy accept;
        oifname "{LAN_IFACE}" ip daddr != @local_ignore counter name "pi_tx"
    }}
    chain postrouting_nat {{
        type nat hook postrouting priority srcnat + 10; policy accept;
        oifname "{LAN_IFACE}" ip saddr {LAN_SUBNET} ip saddr != {GATEWAY_IP} ip daddr != @local_ignore masquerade
    }}
}}
"""


def load_nft_ruleset() -> None:
    ruleset = build_ruleset()
    proc = subprocess.run(
        ["nft", "-f", "-"],
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"nft -f - failed (rc={proc.returncode}): {proc.stderr.strip()}")
    log(
        f"Loaded nftables table ip {NFT_TABLE} "
        f"(iface={LAN_IFACE}, subnet={LAN_SUBNET}, gateway_ip={GATEWAY_IP})"
    )


def cleanup_nft() -> int:
    proc = subprocess.run(
        ["nft", "delete", "table", "ip", NFT_TABLE],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        if "No such file or directory" in proc.stderr or "does not exist" in proc.stderr:
            log(f"Table ip {NFT_TABLE} does not exist (already clean).")
            return 0
        log(f"ERROR deleting table ip {NFT_TABLE}: {proc.stderr.strip()}")
        return proc.returncode
    log(f"Deleted nftables table ip {NFT_TABLE}.")
    return 0


_db_initialized = False
_db_init_lock = threading.Lock()


def init_db() -> None:
    global _db_initialized
    if _db_initialized:
        return
    with _db_init_lock:
        if _db_initialized:
            return
        parent = os.path.dirname(DB_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        conn = sqlite3.connect(DB_PATH, timeout=30.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA wal_autocheckpoint=100;")
            check = conn.execute("PRAGMA quick_check;").fetchone()
            check_val = str(check[0]) if check else "unknown"
            if check_val.lower() != "ok":
                log(f"WARNING: SQLite PRAGMA quick_check returned: {check_val}")
            else:
                log("SQLite PRAGMA quick_check: ok (journal_mode=WAL, synchronous=FULL)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_usage (
                    date TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    rx_packets INTEGER NOT NULL DEFAULT 0,
                    tx_packets INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (date, ip)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS minute_usage (
                    ip TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    rx_packets INTEGER NOT NULL DEFAULT 0,
                    tx_packets INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (ip, ts)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hourly_usage (
                    ip TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    rx_packets INTEGER NOT NULL DEFAULT 0,
                    tx_packets INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (ip, ts)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    ip TEXT PRIMARY KEY,
                    mac TEXT,
                    hostname TEXT,
                    custom_name TEXT,
                    first_seen TEXT,
                    last_seen TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """
            )
            now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                """
                INSERT OR IGNORE INTO devices (ip, hostname, first_seen, last_seen)
                VALUES (?, 'gateway', ?, ?)
                """,
                (GATEWAY_IP, now_str, now_str),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO settings (key, value)
                VALUES ('billing_start_day', ?)
                """,
                (str(DEFAULT_BILLING_START_DAY),),
            )
            conn.commit()
            _db_initialized = True
        finally:
            conn.close()


def open_db() -> sqlite3.Connection:
    init_db()
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=FULL;")
    return conn


def get_billing_start_day() -> int:
    conn = open_db()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'billing_start_day'"
        ).fetchone()
        if row:
            day = int(row["value"])
            if 1 <= day <= 31:
                return day
    except (ValueError, TypeError):
        pass
    finally:
        conn.close()
    return DEFAULT_BILLING_START_DAY


def set_billing_start_day(day: int) -> int:
    if not isinstance(day, int) or day < 1 or day > 31:
        raise ValueError("billing_start_day must be an integer between 1 and 31")
    conn = open_db()
    try:
        conn.execute(
            """
            INSERT INTO settings (key, value) VALUES ('billing_start_day', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (str(day),),
        )
        conn.commit()
    finally:
        conn.close()
    return day


def clamp_day(year: int, month: int, day: int) -> int:
    return min(day, calendar.monthrange(year, month)[1])


def shift_month(year: int, month: int, delta: int):
    idx = (year * 12 + (month - 1)) + delta
    return idx // 12, (idx % 12) + 1


def resolve_billing_cycle(start_day: int, offset: int = 0, today: datetime.date = None):
    today = today or datetime.date.today()
    offset = max(-120, min(0, offset))
    if today.day >= clamp_day(today.year, today.month, start_day):
        by, bm = today.year, today.month
    else:
        by, bm = shift_month(today.year, today.month, -1)
    sy, sm = shift_month(by, bm, offset)
    start_date = datetime.date(sy, sm, clamp_day(sy, sm, start_day))
    ny, nm = shift_month(sy, sm, 1)
    end_date = datetime.date(ny, nm, clamp_day(ny, nm, start_day)) - datetime.timedelta(days=1)
    return start_date.isoformat(), end_date.isoformat()


def resolve_period(period: str, billing_start_day: int = None):
    today = datetime.date.today()
    p = (period or "30d").strip().lower()
    if p == "today":
        s = today.isoformat()
        return p, s, s, None
    if p == "7d":
        return p, (today - datetime.timedelta(days=6)).isoformat(), today.isoformat(), None
    if p == "30d":
        return p, (today - datetime.timedelta(days=29)).isoformat(), today.isoformat(), None
    if p == "month":
        return p, today.replace(day=1).isoformat(), today.isoformat(), None
    if p == "all":
        return p, None, None, None
    m = BILLING_RE.match(p)
    if m:
        offset = int(m.group(1)) if m.group(1) is not None else 0
        offset = max(-120, min(0, offset))
        day = billing_start_day if billing_start_day is not None else get_billing_start_day()
        start_s, end_s = resolve_billing_cycle(day, offset=offset, today=today)
        label = "billing" if offset == 0 else f"billing:{offset}"
        return label, start_s, end_s, offset
    if MONTH_RE.match(p):
        year, month = int(p[:4]), int(p[5:7])
        if 1 <= month <= 12:
            start = datetime.date(year, month, 1)
            ny, nm = shift_month(year, month, 1)
            end = datetime.date(ny, nm, 1) - datetime.timedelta(days=1)
            return p, start.isoformat(), end.isoformat(), None
    return "30d", (today - datetime.timedelta(days=29)).isoformat(), today.isoformat(), None


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    expires_at = now + SESSION_TTL
    conn = open_db()
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        conn.execute(
            "INSERT INTO sessions (token_hash, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, username, now, expires_at),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def validate_session(token: str) -> bool:
    if not token:
        return False
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    conn = open_db()
    try:
        row = conn.execute(
            "SELECT expires_at FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        return bool(row and int(row["expires_at"]) > now)
    finally:
        conn.close()


def delete_session(token: str) -> None:
    if not token:
        return
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = open_db()
    try:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()
    finally:
        conn.close()


class LoginRateLimiter:
    def __init__(self, max_failures: int = LOGIN_MAX_FAILURES, window: int = LOGIN_WINDOW_SECONDS) -> None:
        self._max = max_failures
        self._window = window
        self._failures: dict = {}
        self._lock = threading.Lock()

    def is_blocked(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._failures.get(ip, []) if now - t < self._window]
            if recent:
                self._failures[ip] = recent
            else:
                self._failures.pop(ip, None)
            return len(recent) >= self._max

    def record_failure(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            recent = [t for t in self._failures.get(ip, []) if now - t < self._window]
            recent.append(now)
            self._failures[ip] = recent

    def clear(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)


def parse_nft_counters() -> dict:
    proc = subprocess.run(
        ["nft", "-j", "list", "table", "ip", NFT_TABLE],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"nft -j list failed: {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    result = {}

    for item in data.get("nftables", []):
        if "set" in item:
            s = item["set"]
            name = s.get("name")
            if name == "client_tx":
                direction = "tx"
            elif name == "client_rx":
                direction = "rx"
            else:
                continue
            for entry in s.get("elem", []) or []:
                ip = None
                b = 0
                p = 0
                if isinstance(entry, dict) and "elem" in entry and isinstance(entry["elem"], dict):
                    inner = entry["elem"]
                    ip = inner.get("val")
                    cnt = inner.get("counter") or {}
                    b = int(cnt.get("bytes", 0))
                    p = int(cnt.get("packets", 0))
                elif isinstance(entry, dict) and "val" in entry:
                    ip = entry.get("val")
                    cnt = entry.get("counter") or {}
                    b = int(cnt.get("bytes", 0))
                    p = int(cnt.get("packets", 0))
                if isinstance(ip, str) and ip:
                    result[(direction, ip)] = (b, p)
        elif "counter" in item:
            c = item["counter"]
            name = c.get("name")
            if name == "pi_tx":
                result[("tx", GATEWAY_IP)] = (int(c.get("bytes", 0)), int(c.get("packets", 0)))
            elif name == "pi_rx":
                result[("rx", GATEWAY_IP)] = (int(c.get("bytes", 0)), int(c.get("packets", 0)))
    return result


def read_neighbors() -> list:
    try:
        net = ipaddress.ip_network(LAN_SUBNET, strict=False)
        proc = subprocess.run(
            ["ip", "-j", "neigh", "show", "dev", LAN_IFACE],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        entries = json.loads(proc.stdout)
        pairs = []
        active_states = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}
        for e in entries:
            dst = e.get("dst")
            mac = e.get("lladdr")
            states = set(e.get("state") or [])
            if not dst or not mac:
                continue
            if states and not (states & active_states):
                continue
            try:
                if ipaddress.ip_address(dst) in net:
                    pairs.append((dst, mac.lower()))
            except ValueError:
                continue
        return pairs
    except Exception:
        return []


class TrafficCollector:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev: dict = {}
        self._stop = threading.Event()
        self._last_prune = 0.0
        self._poll_count = 0

    def poll(self) -> dict:
        with self._lock:
            now_epoch = int(time.time())
            now_dt = datetime.datetime.fromtimestamp(now_epoch)
            today_str = now_dt.strftime("%Y-%m-%d")
            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            ts_min = (now_epoch // 60) * 60
            ts_hour = (now_epoch // 3600) * 3600
            curr = parse_nft_counters()

            deltas: dict = {}
            for key, (cb, cp) in curr.items():
                pb, pp = self._prev.get(key, (0, 0))
                db = cb - pb if cb >= pb else cb
                dp = cp - pp if cp >= pp else cp
                self._prev[key] = (cb, cp)
                if db > 0 or dp > 0:
                    direction, ip = key
                    rec = deltas.setdefault(ip, [0, 0, 0, 0])
                    if direction == "rx":
                        rec[0] += db
                        rec[2] += dp
                    else:
                        rec[1] += db
                        rec[3] += dp

            neigh = read_neighbors()
            do_prune = (now_epoch - self._last_prune) >= 3600

            conn = open_db()
            try:
                for ip, (rx_b, tx_b, rx_p, tx_p) in deltas.items():
                    conn.execute(
                        """
                        INSERT INTO daily_usage (date, ip, rx_bytes, tx_bytes, rx_packets, tx_packets)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(date, ip) DO UPDATE SET
                            rx_bytes = rx_bytes + excluded.rx_bytes,
                            tx_bytes = tx_bytes + excluded.tx_bytes,
                            rx_packets = rx_packets + excluded.rx_packets,
                            tx_packets = tx_packets + excluded.tx_packets
                        """,
                        (today_str, ip, rx_b, tx_b, rx_p, tx_p),
                    )
                    conn.execute(
                        """
                        INSERT INTO minute_usage (ip, ts, rx_bytes, tx_bytes, rx_packets, tx_packets)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip, ts) DO UPDATE SET
                            rx_bytes = rx_bytes + excluded.rx_bytes,
                            tx_bytes = tx_bytes + excluded.tx_bytes,
                            rx_packets = rx_packets + excluded.rx_packets,
                            tx_packets = tx_packets + excluded.tx_packets
                        """,
                        (ip, ts_min, rx_b, tx_b, rx_p, tx_p),
                    )
                    conn.execute(
                        """
                        INSERT INTO hourly_usage (ip, ts, rx_bytes, tx_bytes, rx_packets, tx_packets)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip, ts) DO UPDATE SET
                            rx_bytes = rx_bytes + excluded.rx_bytes,
                            tx_bytes = tx_bytes + excluded.tx_bytes,
                            rx_packets = rx_packets + excluded.rx_packets,
                            tx_packets = tx_packets + excluded.tx_packets
                        """,
                        (ip, ts_hour, rx_b, tx_b, rx_p, tx_p),
                    )
                    conn.execute(
                        """
                        INSERT INTO devices (ip, first_seen, last_seen)
                        VALUES (?, ?, ?)
                        ON CONFLICT(ip) DO UPDATE SET last_seen = excluded.last_seen
                        """,
                        (ip, now_str, now_str),
                    )
                for ip, mac in neigh:
                    conn.execute(
                        """
                        INSERT INTO devices (ip, mac, first_seen, last_seen)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(ip) DO UPDATE SET
                            mac = excluded.mac,
                            last_seen = COALESCE(excluded.last_seen, devices.last_seen)
                        """,
                        (ip, mac, now_str, now_str),
                    )
                if do_prune:
                    min_cutoff = now_epoch - MINUTE_RETENTION_DAYS * 86400
                    hour_cutoff = now_epoch - HOURLY_RETENTION_DAYS * 86400
                    conn.execute("DELETE FROM minute_usage WHERE ts < ?", (min_cutoff,))
                    conn.execute("DELETE FROM hourly_usage WHERE ts < ?", (hour_cutoff,))
                conn.commit()
                if do_prune:
                    self._last_prune = now_epoch
                self._poll_count += 1
                if self._poll_count % 10 == 0:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    except Exception as exc:
                        log(f"WARNING during WAL passive checkpoint: {exc}")
            finally:
                conn.close()

            return {"flushed_ips": len(deltas), "timestamp": now_str}

    def run_loop(self) -> None:
        while not self._stop.wait(POLL_INTERVAL):
            try:
                self.poll()
            except Exception as exc:
                log(f"ERROR during poll: {exc}")

    def stop(self) -> None:
        self._stop.set()


def query_usage(period: str) -> dict:
    billing_day = get_billing_start_day()
    p, start, end, billing_offset = resolve_period(period, billing_start_day=billing_day)
    conn = open_db()
    try:
        where = ""
        params: list = []
        if start and end:
            where = "WHERE u.date >= ? AND u.date <= ?"
            params = [start, end]
        rows = conn.execute(
            f"""
            SELECT
                u.ip,
                SUM(u.rx_bytes) AS rx_bytes,
                SUM(u.tx_bytes) AS tx_bytes,
                SUM(u.rx_packets) AS rx_packets,
                SUM(u.tx_packets) AS tx_packets,
                d.mac,
                d.hostname,
                d.custom_name,
                d.first_seen,
                d.last_seen
            FROM daily_usage u
            LEFT JOIN devices d ON d.ip = u.ip
            {where}
            GROUP BY u.ip
            ORDER BY (SUM(u.rx_bytes) + SUM(u.tx_bytes)) DESC, u.ip ASC
            """,
            params,
        ).fetchall()
    finally:
        conn.close()

    devices = []
    tot_rx = 0
    tot_tx = 0
    for r in rows:
        rx = int(r["rx_bytes"] or 0)
        tx = int(r["tx_bytes"] or 0)
        tot_rx += rx
        tot_tx += tx
        custom = (r["custom_name"] or "").strip()
        host = (r["hostname"] or "").strip()
        devices.append(
            {
                "ip": r["ip"],
                "mac": r["mac"] or "",
                "hostname": host,
                "custom_name": custom,
                "display_name": custom or host or r["ip"],
                "rx_bytes": rx,
                "tx_bytes": tx,
                "total_bytes": rx + tx,
                "rx_packets": int(r["rx_packets"] or 0),
                "tx_packets": int(r["tx_packets"] or 0),
                "first_seen": r["first_seen"] or "",
                "last_seen": r["last_seen"] or "",
            }
        )
    out = {
        "period": p,
        "start_date": start,
        "end_date": end,
        "billing_start_day": billing_day,
        "devices": devices,
        "totals": {
            "rx_bytes": tot_rx,
            "tx_bytes": tot_tx,
            "total_bytes": tot_rx + tot_tx,
        },
    }
    if billing_offset is not None:
        out["billing_offset"] = billing_offset
    return out


def query_daily(ip: str, period: str) -> dict:
    billing_day = get_billing_start_day()
    p, start, end, _ = resolve_period(period, billing_start_day=billing_day)
    conn = open_db()
    try:
        clauses = []
        params: list = []
        if ip:
            clauses.append("ip = ?")
            params.append(ip)
        if start and end:
            clauses.append("date >= ? AND date <= ?")
            params.extend([start, end])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"""
            SELECT date, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
            FROM daily_usage
            {where}
            GROUP BY date
            ORDER BY date DESC
            """,
            params,
        ).fetchall()
    finally:
        conn.close()
    days = []
    for r in rows:
        rx = int(r["rx_bytes"] or 0)
        tx = int(r["tx_bytes"] or 0)
        days.append(
            {
                "date": r["date"],
                "rx_bytes": rx,
                "tx_bytes": tx,
                "total_bytes": rx + tx,
            }
        )
    return {"ip": ip or None, "period": p, "start_date": start, "end_date": end, "days": days}


def query_timeseries(ip: str, time_range: str, period: str = "30d") -> dict:
    raw = (time_range or "").strip().lower()
    if raw in VALID_RANGES:
        r_key = raw
    elif raw in LEGACY_GRANULARITY_TO_RANGE:
        r_key = LEGACY_GRANULARITY_TO_RANGE[raw]
    else:
        r_key = "24h"

    clean_ip = (ip or "").strip()
    if clean_ip:
        ipaddress.ip_address(clean_ip)

    billing_day = get_billing_start_day()
    p, _start, _end, _ = resolve_period(period, billing_start_day=billing_day)
    now_epoch = int(time.time())
    today = datetime.date.today()

    points = []
    range_label = ""
    granularity = "1d"
    tot_rx = 0
    tot_tx = 0

    conn = open_db()
    try:
        if r_key in ("1h", "6h", "24h"):
            step, num_buckets, title, granularity = {
                "1h": (60, 60, "Last 1 hour", "1m"),
                "6h": (300, 72, "Last 6 hours", "5m"),
                "24h": (900, 96, "Last 24 hours", "15m"),
            }[r_key]
            end_ts = (now_epoch // step) * step
            start_ts = end_ts - (num_buckets - 1) * step
            query_end = end_ts + step - 1
            clauses = ["ts >= ? AND ts <= ?"]
            params: list = [start_ts, query_end]
            if clean_ip:
                clauses.insert(0, "ip = ?")
                params.insert(0, clean_ip)
            where = "WHERE " + " AND ".join(clauses)
            rows = conn.execute(
                f"""
                SELECT (ts / ?) * ? AS bucket,
                       SUM(rx_bytes) AS rx_bytes,
                       SUM(tx_bytes) AS tx_bytes
                FROM minute_usage
                {where}
                GROUP BY bucket
                """,
                [step, step] + params,
            ).fetchall()
            by_bucket = {int(r["bucket"]): (int(r["rx_bytes"] or 0), int(r["tx_bytes"] or 0)) for r in rows}
            for i in range(num_buckets):
                bts = start_ts + i * step
                dt = datetime.datetime.fromtimestamp(bts)
                rx, tx = by_bucket.get(bts, (0, 0))
                tot_rx += rx
                tot_tx += tx
                if r_key == "1h":
                    label = dt.strftime("%H:%M")
                    tooltip = dt.strftime("%Y-%m-%d %H:%M")
                else:
                    dt_end = datetime.datetime.fromtimestamp(bts + step)
                    label = dt.strftime("%H:%M") if r_key == "6h" else dt.strftime("%m-%d %H:%M")
                    tooltip = f"{dt.strftime('%Y-%m-%d %H:%M')} \u2013 {dt_end.strftime('%H:%M')}"
                points.append({
                    "ts": bts,
                    "label": label,
                    "tooltip": tooltip,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx,
                })
            s_dt = datetime.datetime.fromtimestamp(start_ts)
            e_dt = datetime.datetime.fromtimestamp(end_ts)
            range_label = f"{title} \u00b7 {granularity} buckets ({s_dt.strftime('%m-%d %H:%M')} \u2013 {e_dt.strftime('%m-%d %H:%M')})"

        elif r_key == "7d":
            step = 3600
            num_buckets = 168
            granularity = "1h"
            end_ts = (now_epoch // step) * step
            start_ts = end_ts - (num_buckets - 1) * step
            query_end = end_ts + step - 1
            clauses = ["ts >= ? AND ts <= ?"]
            params = [start_ts, query_end]
            if clean_ip:
                clauses.insert(0, "ip = ?")
                params.insert(0, clean_ip)
            where = "WHERE " + " AND ".join(clauses)
            rows = conn.execute(
                f"""
                SELECT (ts / ?) * ? AS bucket,
                       SUM(rx_bytes) AS rx_bytes,
                       SUM(tx_bytes) AS tx_bytes
                FROM hourly_usage
                {where}
                GROUP BY bucket
                """,
                [step, step] + params,
            ).fetchall()
            by_bucket = {int(r["bucket"]): (int(r["rx_bytes"] or 0), int(r["tx_bytes"] or 0)) for r in rows}
            for i in range(num_buckets):
                bts = start_ts + i * step
                dt = datetime.datetime.fromtimestamp(bts)
                rx, tx = by_bucket.get(bts, (0, 0))
                tot_rx += rx
                tot_tx += tx
                label = dt.strftime("%m-%d %H:00")
                tooltip = f"{dt.strftime('%Y-%m-%d %H:00')} \u2013 {(dt + datetime.timedelta(hours=1)).strftime('%H:00')}"
                points.append({
                    "ts": bts,
                    "label": label,
                    "tooltip": tooltip,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx,
                })
            s_dt = datetime.datetime.fromtimestamp(start_ts)
            e_dt = datetime.datetime.fromtimestamp(end_ts)
            range_label = f"Last 7 days \u00b7 1h buckets ({s_dt.strftime('%Y-%m-%d %H:00')} \u2013 {e_dt.strftime('%Y-%m-%d %H:00')})"

        elif r_key == "30d":
            granularity = "1d"
            e_date = today
            s_date = today - datetime.timedelta(days=29)
            clauses = ["date >= ? AND date <= ?"]
            params = [s_date.isoformat(), e_date.isoformat()]
            if clean_ip:
                clauses.insert(0, "ip = ?")
                params.insert(0, clean_ip)
            where = "WHERE " + " AND ".join(clauses)
            rows = conn.execute(
                f"""
                SELECT date, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
                FROM daily_usage
                {where}
                GROUP BY date
                """,
                params,
            ).fetchall()
            by_date = {r["date"]: (int(r["rx_bytes"] or 0), int(r["tx_bytes"] or 0)) for r in rows}
            cur = s_date
            while cur <= e_date:
                ds = cur.isoformat()
                rx, tx = by_date.get(ds, (0, 0))
                tot_rx += rx
                tot_tx += tx
                bts = int(datetime.datetime(cur.year, cur.month, cur.day).timestamp())
                points.append({
                    "ts": bts,
                    "label": cur.strftime("%m-%d"),
                    "tooltip": ds,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx,
                })
                cur += datetime.timedelta(days=1)
            range_label = f"Last 30 days \u00b7 1d buckets ({s_date.isoformat()} to {e_date.isoformat()})"

        elif r_key == "90d":
            granularity = "1w"
            today_mon = today - datetime.timedelta(days=today.weekday())
            s_mon = today_mon - datetime.timedelta(weeks=12)
            e_mon = today_mon
            q_end = e_mon + datetime.timedelta(days=6)
            clauses = ["date >= ? AND date <= ?"]
            params = [s_mon.isoformat(), q_end.isoformat()]
            if clean_ip:
                clauses.insert(0, "ip = ?")
                params.insert(0, clean_ip)
            where = "WHERE " + " AND ".join(clauses)
            rows = conn.execute(
                f"""
                SELECT date, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
                FROM daily_usage
                {where}
                GROUP BY date
                """,
                params,
            ).fetchall()
            by_week: dict = {}
            for r in rows:
                d_obj = datetime.date.fromisoformat(r["date"])
                mon = (d_obj - datetime.timedelta(days=d_obj.weekday())).isoformat()
                prx, ptx = by_week.get(mon, (0, 0))
                by_week[mon] = (prx + int(r["rx_bytes"] or 0), ptx + int(r["tx_bytes"] or 0))
            cur = s_mon
            while cur <= e_mon:
                ws = cur.isoformat()
                we = (cur + datetime.timedelta(days=6)).isoformat()
                rx, tx = by_week.get(ws, (0, 0))
                tot_rx += rx
                tot_tx += tx
                bts = int(datetime.datetime(cur.year, cur.month, cur.day).timestamp())
                iso_y, iso_w, _ = cur.isocalendar()
                points.append({
                    "ts": bts,
                    "label": cur.strftime("%m-%d"),
                    "tooltip": f"{iso_y}-W{iso_w:02d} ({ws} to {we})",
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx,
                })
                cur += datetime.timedelta(weeks=1)
            range_label = f"Last 90 days \u00b7 1w buckets ({s_mon.isoformat()} to {q_end.isoformat()})"

        elif r_key == "all":
            min_row = conn.execute(
                "SELECT MIN(date) AS d FROM daily_usage" + (" WHERE ip = ?" if clean_ip else ""),
                ([clean_ip] if clean_ip else []),
            ).fetchone()
            first_d = datetime.date.fromisoformat(min_row["d"]) if (min_row and min_row["d"]) else today
            if first_d > today:
                first_d = today
            span_days = (today - first_d).days + 1
            if span_days <= 45:
                granularity = "1d"
                clauses = ["date >= ? AND date <= ?"]
                params = [first_d.isoformat(), today.isoformat()]
                if clean_ip:
                    clauses.insert(0, "ip = ?")
                    params.insert(0, clean_ip)
                where = "WHERE " + " AND ".join(clauses)
                rows = conn.execute(
                    f"""
                    SELECT date, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
                    FROM daily_usage
                    {where}
                    GROUP BY date
                    """,
                    params,
                ).fetchall()
                by_date = {r["date"]: (int(r["rx_bytes"] or 0), int(r["tx_bytes"] or 0)) for r in rows}
                cur = first_d
                while cur <= today:
                    ds = cur.isoformat()
                    rx, tx = by_date.get(ds, (0, 0))
                    tot_rx += rx
                    tot_tx += tx
                    bts = int(datetime.datetime(cur.year, cur.month, cur.day).timestamp())
                    points.append({
                        "ts": bts,
                        "label": cur.strftime("%m-%d"),
                        "tooltip": ds,
                        "rx_bytes": rx,
                        "tx_bytes": tx,
                        "total_bytes": rx + tx,
                    })
                    cur += datetime.timedelta(days=1)
                range_label = f"All recorded \u00b7 1d buckets ({first_d.isoformat()} to {today.isoformat()})"
            elif span_days <= 180:
                granularity = "1w"
                s_mon = first_d - datetime.timedelta(days=first_d.weekday())
                e_mon = today - datetime.timedelta(days=today.weekday())
                q_end = e_mon + datetime.timedelta(days=6)
                clauses = ["date >= ? AND date <= ?"]
                params = [s_mon.isoformat(), q_end.isoformat()]
                if clean_ip:
                    clauses.insert(0, "ip = ?")
                    params.insert(0, clean_ip)
                where = "WHERE " + " AND ".join(clauses)
                rows = conn.execute(
                    f"""
                    SELECT date, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
                    FROM daily_usage
                    {where}
                    GROUP BY date
                    """,
                    params,
                ).fetchall()
                by_week = {}
                for r in rows:
                    d_obj = datetime.date.fromisoformat(r["date"])
                    mon = (d_obj - datetime.timedelta(days=d_obj.weekday())).isoformat()
                    prx, ptx = by_week.get(mon, (0, 0))
                    by_week[mon] = (prx + int(r["rx_bytes"] or 0), ptx + int(r["tx_bytes"] or 0))
                cur = s_mon
                while cur <= e_mon:
                    ws = cur.isoformat()
                    we = (cur + datetime.timedelta(days=6)).isoformat()
                    rx, tx = by_week.get(ws, (0, 0))
                    tot_rx += rx
                    tot_tx += tx
                    bts = int(datetime.datetime(cur.year, cur.month, cur.day).timestamp())
                    iso_y, iso_w, _ = cur.isocalendar()
                    points.append({
                        "ts": bts,
                        "label": cur.strftime("%m-%d"),
                        "tooltip": f"{iso_y}-W{iso_w:02d} ({ws} to {we})",
                        "rx_bytes": rx,
                        "tx_bytes": tx,
                        "total_bytes": rx + tx,
                    })
                    cur += datetime.timedelta(weeks=1)
                range_label = f"All recorded \u00b7 1w buckets ({s_mon.isoformat()} to {q_end.isoformat()})"
            else:
                granularity = "1mo"
                sy, sm = first_d.year, first_d.month
                ey, em = today.year, today.month
                s_month_str = f"{sy:04d}-{sm:02d}"
                e_month_str = f"{ey:04d}-{em:02d}"
                clauses = ["substr(date, 1, 7) >= ? AND substr(date, 1, 7) <= ?"]
                params = [s_month_str, e_month_str]
                if clean_ip:
                    clauses.insert(0, "ip = ?")
                    params.insert(0, clean_ip)
                where = "WHERE " + " AND ".join(clauses)
                rows = conn.execute(
                    f"""
                    SELECT substr(date, 1, 7) AS m,
                           SUM(rx_bytes) AS rx_bytes,
                           SUM(tx_bytes) AS tx_bytes
                    FROM daily_usage
                    {where}
                    GROUP BY m
                    """,
                    params,
                ).fetchall()
                by_month = {r["m"]: (int(r["rx_bytes"] or 0), int(r["tx_bytes"] or 0)) for r in rows}
                cy, cm = sy, sm
                while (cy, cm) <= (ey, em):
                    ms = f"{cy:04d}-{cm:02d}"
                    rx, tx = by_month.get(ms, (0, 0))
                    tot_rx += rx
                    tot_tx += tx
                    bts = int(datetime.datetime(cy, cm, 1).timestamp())
                    points.append({
                        "ts": bts,
                        "label": ms,
                        "tooltip": ms,
                        "rx_bytes": rx,
                        "tx_bytes": tx,
                        "total_bytes": rx + tx,
                    })
                    cy, cm = shift_month(cy, cm, 1)
                range_label = f"All recorded \u00b7 1mo buckets ({s_month_str} to {e_month_str})"
    finally:
        conn.close()

    return {
        "ip": clean_ip or None,
        "range": r_key,
        "granularity": granularity,
        "period": p,
        "range_label": range_label,
        "points": points,
        "totals": {
            "rx_bytes": tot_rx,
            "tx_bytes": tot_tx,
            "total_bytes": tot_rx + tot_tx,
        },
    }


def query_months() -> list:
    conn = open_db()
    try:
        rows = conn.execute(
            "SELECT DISTINCT substr(date, 1, 7) AS m FROM daily_usage ORDER BY m DESC"
        ).fetchall()
    finally:
        conn.close()
    return [r["m"] for r in rows if r["m"]]


def rename_device(ip: str, name: str) -> None:
    ipaddress.ip_address(ip)
    clean_name = name.strip()[:80]
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = open_db()
    try:
        conn.execute(
            """
            INSERT INTO devices (ip, custom_name, first_seen, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET custom_name = excluded.custom_name
            """,
            (ip, clean_name or None, now_str, now_str),
        )
        conn.commit()
    finally:
        conn.close()


class HTTPSServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionResetError, BrokenPipeError, TimeoutError, OSError)):
            log(f"TLS/socket error from {client_address[0]}: {exc}")
            return
        super().handle_error(request, client_address)


def make_handler(collector: TrafficCollector, rate_limiter: LoginRateLimiter):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _client_ip(self) -> str:
            if TRUST_PROXY:
                hdr = self.headers.get("X-Real-IP", "").strip()
                if hdr:
                    return hdr
            return self.client_address[0]

        def _session_token(self) -> str:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return ""
            cookie = SimpleCookie()
            try:
                cookie.load(raw)
            except Exception:
                return ""
            morsel = cookie.get(SESSION_COOKIE)
            return morsel.value if morsel else ""

        def _is_authenticated(self) -> bool:
            return validate_session(self._session_token())

        def _require_csrf(self) -> bool:
            return self.headers.get("X-Requested-With", "").strip() == "XMLHttpRequest"

        def _send_security_headers(self) -> None:
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)

        def _send_json(self, obj: dict, status: int = 200, extra_headers: dict = None) -> None:
            payload = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def _send_html(self, html: str, status: int = 200) -> None:
            payload = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(payload)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 65536:
                raise ValueError("request body too large")
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                if parsed.path == "/healthz":
                    self._send_json({"status": "ok"})
                    return
                if parsed.path == "/login":
                    self._send_html(LOGIN_HTML)
                    return
                if parsed.path == "/":
                    if self._is_authenticated():
                        self._send_html(DASHBOARD_HTML)
                    else:
                        self._send_html(LOGIN_HTML)
                    return

                # All API routes below require authentication
                if not self._is_authenticated():
                    self._send_json({"error": "unauthorized"}, 401)
                    return

                if parsed.path == "/api/usage":
                    period = (qs.get("period") or ["30d"])[0]
                    self._send_json(query_usage(period))
                elif parsed.path == "/api/daily":
                    ip = (qs.get("ip") or [""])[0].strip()
                    period = (qs.get("period") or ["30d"])[0]
                    self._send_json(query_daily(ip, period))
                elif parsed.path == "/api/timeseries":
                    ip = (qs.get("ip") or [""])[0].strip()
                    time_range = (qs.get("range") or [""])[0]
                    if not time_range:
                        time_range = (qs.get("granularity") or ["24h"])[0]
                    period = (qs.get("period") or ["30d"])[0]
                    self._send_json(query_timeseries(ip, time_range, period))
                elif parsed.path == "/api/months":
                    self._send_json({"months": query_months()})
                elif parsed.path == "/api/settings":
                    self._send_json({"billing_start_day": get_billing_start_day()})
                else:
                    self._send_json({"error": "not found"}, 404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 500)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            try:
                if parsed.path == "/api/login":
                    client_ip = self._client_ip()
                    if rate_limiter.is_blocked(client_ip):
                        self._send_json({"error": "Too many failed attempts. Try again later."}, 429)
                        return
                    body = self._read_json_body()
                    username = str(body.get("username", ""))
                    password = str(body.get("password", ""))
                    if not verify_credentials(username, password):
                        rate_limiter.record_failure(client_ip)
                        log(f"Failed login attempt from {client_ip} for user {username!r}")
                        self._send_json({"error": "Invalid username or password"}, 401)
                        return
                    rate_limiter.clear(client_ip)
                    token = create_session(AUTH_USERNAME)
                    cookie_val = (
                        f"{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_TTL}; "
                        f"HttpOnly; Secure; SameSite=Lax"
                    )
                    log(f"Successful login from {client_ip}")
                    self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie_val})
                    return

                # All other POST routes require authentication + CSRF header
                if not self._is_authenticated():
                    self._send_json({"error": "unauthorized"}, 401)
                    return
                if not self._require_csrf():
                    self._send_json({"error": "missing CSRF header"}, 403)
                    return

                if parsed.path == "/api/logout":
                    delete_session(self._session_token())
                    cookie_val = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                    self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie_val})
                elif parsed.path == "/api/flush":
                    info = collector.poll()
                    self._send_json({"ok": True, **info})
                elif parsed.path == "/api/rename":
                    body = self._read_json_body()
                    ip = str(body.get("ip", "")).strip()
                    name = str(body.get("name", ""))
                    if not ip:
                        self._send_json({"error": "missing ip"}, 400)
                        return
                    rename_device(ip, name)
                    self._send_json({"ok": True, "ip": ip, "name": name.strip()})
                elif parsed.path == "/api/settings":
                    body = self._read_json_body()
                    if "billing_start_day" not in body:
                        self._send_json({"error": "missing billing_start_day"}, 400)
                        return
                    day = set_billing_start_day(int(body["billing_start_day"]))
                    self._send_json({"ok": True, "billing_start_day": day})
                else:
                    self._send_json({"error": "not found"}, 404)
            except ValueError as exc:
                self._send_json({"error": f"invalid input: {exc}"}, 400)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 500)

    return Handler


def print_report(period: str) -> int:
    data = query_usage(period)
    range_str = (
        f"{data['start_date']} to {data['end_date']}"
        if data["start_date"] and data["end_date"]
        else "all recorded dates"
    )
    extra = (
        f", cycle starts day {data['billing_start_day']}"
        if str(data["period"]).startswith("billing")
        else ""
    )
    print(f"LAN Traffic Report ({data['period']}: {range_str}{extra})")
    devices = data["devices"]
    if not devices:
        print("No traffic recorded for this period.")
        return 0

    rows = []
    for d in devices:
        rows.append(
            (
                d["display_name"][:24],
                d["ip"],
                d["mac"] or "-",
                fmt_bytes(d["rx_bytes"]),
                fmt_bytes(d["tx_bytes"]),
                fmt_bytes(d["total_bytes"]),
            )
        )
    headers = ("NAME", "IP", "MAC", "DOWNLOAD", "UPLOAD", "TOTAL")
    totals = (
        "TOTAL",
        "",
        "",
        fmt_bytes(data["totals"]["rx_bytes"]),
        fmt_bytes(data["totals"]["tx_bytes"]),
        fmt_bytes(data["totals"]["total_bytes"]),
    )
    widths = [
        max(len(headers[i]), len(totals[i]), *(len(r[i]) for r in rows))
        for i in range(6)
    ]

    def fmt_row(r):
        return (
            f"{r[0]:<{widths[0]}}  {r[1]:<{widths[1]}}  {r[2]:<{widths[2]}}  "
            f"{r[3]:>{widths[3]}}  {r[4]:>{widths[4]}}  {r[5]:>{widths[5]}}"
        )

    sep = "-" * (sum(widths) + 10)
    print(sep)
    print(fmt_row(headers))
    print(sep)
    for r in rows:
        print(fmt_row(r))
    print(sep)
    print(fmt_row(totals))
    return 0


def cmd_hash_password() -> int:
    if len(sys.argv) >= 3:
        pw = sys.argv[2]
    elif sys.stdin.isatty():
        pw = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if pw != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
    else:
        pw = sys.stdin.readline().rstrip("\r\n")
    if not pw:
        print("Password cannot be empty.", file=sys.stderr)
        return 1
    print(hash_password(pw))
    return 0


def cmd_healthcheck() -> int:
    import urllib.request

    ctx = ssl._create_unverified_context()
    url = f"https://127.0.0.1:{WEB_PORT}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=4, context=ctx) as resp:
            return 0 if resp.status == 200 else 1
    except Exception:
        return 1


def cmd_revoke_sessions() -> int:
    conn = open_db()
    try:
        cur = conn.execute("DELETE FROM sessions")
        conn.commit()
        count = cur.rowcount if cur.rowcount >= 0 else 0
    finally:
        conn.close()
    log(f"Revoked {count} active session(s).")
    return 0


def run_daemon() -> int:
    ensure_auth_configured()
    check_host_sysctls()
    ensure_tls_cert()
    open_db().close()
    load_nft_ruleset()

    collector = TrafficCollector()
    try:
        collector.poll()
    except Exception as exc:
        log(f"WARNING during initial poll: {exc}")

    rate_limiter = LoginRateLimiter()
    server = HTTPSServer((WEB_HOST, WEB_PORT), make_handler(collector, rate_limiter))
    server.daemon_threads = True

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
    server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)

    def handle_signal(signum, _frame):
        log(f"Received signal {signum}, flushing counters and shutting down...")
        collector.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    poll_thread = threading.Thread(target=collector.run_loop, daemon=True)
    poll_thread.start()

    log(f"HTTPS dashboard listening on https://{WEB_HOST}:{WEB_PORT} (poll interval: {POLL_INTERVAL}s)")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        collector.stop()
        poll_thread.join(timeout=2)
        try:
            collector.poll()
            chk = open_db()
            try:
                chk.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                chk.close()
            log("Final counter flush & WAL checkpoint complete. Leaving nftables table intact for seamless restart.")
        except Exception as exc:
            log(f"ERROR during final flush: {exc}")
    return 0


def main() -> int:
    if len(sys.argv) >= 2:
        cmd = sys.argv[1].lower()
        if cmd == "report":
            period = sys.argv[2] if len(sys.argv) >= 3 else "30d"
            return print_report(period)
        if cmd == "hash-password":
            return cmd_hash_password()
        if cmd == "cleanup":
            return cleanup_nft()
        if cmd == "healthcheck":
            return cmd_healthcheck()
        if cmd == "revoke-sessions":
            return cmd_revoke_sessions()
        print(
            f"Usage: {sys.argv[0]} [report [today|7d|30d|month|billing|billing:-1|YYYY-MM|all] "
            "| hash-password | revoke-sessions | cleanup | healthcheck]",
            file=sys.stderr,
        )
        return 1
    return run_daemon()


if __name__ == "__main__":
    sys.exit(main())
