# Email Path Visualizer

Paste the raw headers of an email and see the route it travelled on a map. The tool reads the `Received:` headers, extracts the public IP address of every hop, looks up each IP's location and draws the path from sender to receiver. Useful for email forensics and phishing analysis.

> Use it only on emails you are allowed to analyse. Email headers contain personal information.

## What is inside

| Folder | What it is |
|---|---|
| `standalone/email_header_path_visualizer.html` | Single-file tool with a built-in SVG world map. No install needed. |
| `standalone/email_path_tracer.html` | Single-file tool with an interactive Leaflet map. No install needed. |
| `backend/` | Optional Node.js / Express API that parses headers and does the geo-lookup. |

## Quick start (standalone)

Open either HTML file in a browser, paste the full raw headers and click analyse. An internet connection is needed for the IP lookups (and for map tiles and fonts in `email_path_tracer.html`).

How to get raw headers: in Gmail open the email, menu (three dots), **Show original**. In Outlook, **File > Properties > Internet headers**.

## Backend API

Requires Node.js 18+.

```bash
cd backend
npm install
npm start          # http://localhost:3001  (set PORT to change)
```

`POST /analyze` with JSON `{ "headers": "<raw email headers>" }`

```json
{
  "meta": { "subject": "...", "from": "...", "to": "...", "date": "...", "messageId": "...", "totalHops": 3 },
  "hops": [
    { "hopNumber": 1, "ip": "203.0.113.5", "country": "...", "city": "...", "isp": "...", "lat": 0, "lon": 0, "status": "success" }
  ]
}
```

`GET /health` returns `{ "status": "ok" }`.

How it works:

1. Unfolds multi-line `Received:` headers and reverses them so the route reads sender to receiver.
2. Extracts IPv4 addresses and drops private, loopback, link-local and CGNAT ranges.
3. Looks up all public IPs in one batch request to ip-api.com.
4. Returns the hops plus basic header metadata.

## Known limitations

- Geo-location comes from ip-api.com. Its free plan is HTTP-only, non-commercial and limited to about 45 requests per minute. The standalone pages call the HTTPS endpoint, which ip-api only serves with a paid key, so lookups there may fail on the free plan. The backend uses the free HTTP endpoint.
- Only IPv4 addresses are extracted.
- IP location is approximate (usually the ISP or data centre, not the sender's home). Headers can also be forged below the first trusted hop.
- The backend allows any origin (CORS) and has no rate limiting, so it is meant for local use.
