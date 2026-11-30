#!/usr/bin/env python3
"""Minimal egress-IP probe for Shiper. Python standard library only."""
import html
import json
import os
import platform
import socket
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
TIMEOUT = 5


def _get(url):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "shiper-probe/1.0", "Accept": "application/json, text/plain, */*"},
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8", "replace").strip()


def egress_info():
    info = {"source": None, "ip": None, "org": None, "asn": None, "org_name": None,
            "city": None, "region": None, "country": None, "loc": None, "timezone": None}
    try:
        data = json.loads(_get("https://ipinfo.io/json"))
        org = (data.get("org") or "").strip()
        asn, _, org_name = org.partition(" ")
        info.update({
            "source": "ipinfo.io",
            "ip": data.get("ip"),
            "org": org or None,
            "asn": asn or None,
            "org_name": org_name or None,
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
            "loc": data.get("loc"),
            "timezone": data.get("timezone"),
        })
        return info
    except Exception as exc:  # noqa: BLE001
        info["error"] = "ipinfo.io: %s" % exc
    for url in ("https://ifconfig.me/ip", "https://api.ipify.org?format=json"):
        try:
            raw = _get(url)
            ip = json.loads(raw).get("ip") if raw.startswith("{") else raw
            info.update({"source": url.split("/")[2], "ip": ip})
            return info
        except Exception as exc:  # noqa: BLE001
            info["error"] = (info.get("error", "") + " | %s: %s" % (url.split("/")[2], exc)).strip(" |")
    return info


def host_info():
    u = platform.uname()
    return {
        "hostname": socket.gethostname(),
        "system": u.system,
        "release": u.release,
        "machine": u.machine,
        "python": platform.python_version(),
        "port": PORT,
    }


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shiper egress probe</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px 48px; min-height: 100vh;
    background: radial-gradient(1200px 600px at 20% -10%, #16202c 0%, #0b0e13 55%, #07090c 100%);
    color: #e6edf3; font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  .wrap {{ max-width: 860px; margin: 0 auto; }}
  h1 {{ font-size: 20px; margin: 0 0 4px; letter-spacing: .2px; }}
  .sub {{ color: #8b98a5; font-size: 13px; margin-bottom: 24px; }}
  .ip {{
    background: linear-gradient(180deg, #121a24, #0d141c); border: 1px solid #223041;
    border-radius: 14px; padding: 20px 22px; margin-bottom: 18px;
  }}
  .label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .12em; color: #7d8b99; }}
  .big {{ font-size: 30px; font-weight: 600; margin: 6px 0 10px; color: #6ee7b7; word-break: break-all; }}
  .org {{ color: #c9d4df; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }}
  .card {{ background: #0f151d; border: 1px solid #1d2735; border-radius: 12px; padding: 16px 18px; }}
  .card h2 {{ font-size: 12px; text-transform: uppercase; letter-spacing: .12em; color: #7d8b99; margin: 0 0 10px; font-weight: 600; }}
  dl {{ margin: 0; display: grid; grid-template-columns: 92px 1fr; gap: 6px 10px; }}
  dt {{ color: #8b98a5; }}
  dd {{ margin: 0; color: #e6edf3; word-break: break-word; }}
  .note {{ margin-top: 18px; color: #8b98a5; font-size: 12px; }}
  .err {{ color: #fca5a5; }}
  a {{ color: #7dd3fc; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Shiper egress probe</h1>
  <div class="sub">Public egress IP as seen from this running container &middot; served over HTTP</div>

  <div class="ip">
    <div class="label">Public egress IP</div>
    <div class="big">{ip}</div>
    <div class="org">{org}</div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Location</h2>
      <dl>
        <dt>City</dt><dd>{city}</dd>
        <dt>Region</dt><dd>{region}</dd>
        <dt>Country</dt><dd>{country}</dd>
        <dt>Coords</dt><dd>{loc}</dd>
        <dt>Timezone</dt><dd>{timezone}</dd>
      </dl>
    </div>
    <div class="card">
      <h2>Network</h2>
      <dl>
        <dt>ASN</dt><dd>{asn}</dd>
        <dt>Org</dt><dd>{org_name}</dd>
        <dt>Source</dt><dd>{source}</dd>
      </dl>
    </div>
    <div class="card">
      <h2>Host</h2>
      <dl>
        <dt>Hostname</dt><dd>{hostname}</dd>
        <dt>System</dt><dd>{system} {release}</dd>
        <dt>Machine</dt><dd>{machine}</dd>
        <dt>Python</dt><dd>{python}</dd>
        <dt>Port</dt><dd>{port}</dd>
      </dl>
    </div>
  </div>
  <div class="note">Lookup via ipinfo.io (5s timeout), fallback ifconfig.me / ipify &middot; <a href="/json">/json</a> &middot; <a href="/healthz">/healthz</a>{err}</div>
</div>
</body>
</html>
"""


def esc(value):
    if value is None or value == "":
        return "&mdash;"
    return html.escape(str(value))


class Handler(BaseHTTPRequestHandler):
    server_version = "shiper-probe/1.0"

    def _send(self, code, body, content_type):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path == "/healthz":
            self._send(200, json.dumps({"status": "ok"}), "application/json")
            return
        if path in ("/json", "/api"):
            payload = {"host": host_info(), "egress": egress_info()}
            self._send(200, json.dumps(payload, indent=2), "application/json; charset=utf-8")
            return
        if path != "/":
            self._send(404, json.dumps({"error": "not found"}), "application/json")
            return
        host = host_info()
        net = egress_info()
        err = ""
        if net.get("error") and not net.get("ip"):
            err = ' <span class="err">(%s)</span>' % esc(net["error"])
        body = PAGE.format(
            ip=esc(net.get("ip")), org=esc(net.get("org")),
            city=esc(net.get("city")), region=esc(net.get("region")),
            country=esc(net.get("country")), loc=esc(net.get("loc")),
            timezone=esc(net.get("timezone")), asn=esc(net.get("asn")),
            org_name=esc(net.get("org_name")), source=esc(net.get("source")),
            hostname=esc(host["hostname"]), system=esc(host["system"]),
            release=esc(host["release"]), machine=esc(host["machine"]),
            python=esc(host["python"]), port=esc(host["port"]), err=err,
        )
        self._send(200, body, "text/html; charset=utf-8")

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("shiper-probe listening on 0.0.0.0:%d" % PORT, flush=True)
    srv.serve_forever()
