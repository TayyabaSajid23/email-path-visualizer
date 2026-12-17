'use strict';

const express = require('express');
const cors    = require('cors');
const axios   = require('axios');

const app  = express();
const PORT = process.env.PORT || 3001;

app.use(cors());
app.use(express.json({ limit: '2mb' }));

// ─── IP UTILITIES ────────────────────────────────────────────

const PRIVATE_IP_PATTERNS = [
  /^127\./,                          // loopback
  /^0\./,                            // invalid
  /^10\./,                           // RFC1918
  /^192\.168\./,                     // RFC1918
  /^172\.(1[6-9]|2\d|3[01])\./,     // RFC1918
  /^::1$/,                           // IPv6 loopback
  /^fe80:/i,                         // IPv6 link-local
  /^fc00:/i,                         // IPv6 unique-local
  /^fd[0-9a-f]{2}:/i,               // IPv6 unique-local
  /^169\.254\./,                     // link-local
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGNAT
];

function isPrivateIP(ip) {
  return PRIVATE_IP_PATTERNS.some(re => re.test(ip));
}

function isValidIPv4(ip) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) &&
    ip.split('.').every(n => parseInt(n, 10) <= 255);
}

// ─── EMAIL HEADER PARSER ─────────────────────────────────────
// Extracts IPs from all Received: headers, preserving order
// (oldest hop first — email headers are newest-first in raw form).

function extractHopIPs(rawHeaders) {
  // Unfold multi-line headers (RFC 5322 folding)
  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, ' ');

  const lines = unfolded.split(/\r?\n/);
  const receivedHeaders = [];
  let current = null;

  for (const line of lines) {
    if (/^Received:/i.test(line)) {
      if (current !== null) receivedHeaders.push(current);
      current = line;
    } else if (current !== null && /^[ \t]/.test(line)) {
      current += ' ' + line.trim();
    } else if (current !== null) {
      receivedHeaders.push(current);
      current = null;
    }
  }
  if (current !== null) receivedHeaders.push(current);

  // IPv4 extraction regex — matches all IPs in the header value
  const ipRegex = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;

  // Headers are newest-first; reverse so route flows source → destination
  const reversed = receivedHeaders.reverse();

  const seen  = new Set();
  const hops  = [];

  for (let i = 0; i < reversed.length; i++) {
    const header = reversed[i];
    let match;
    while ((match = ipRegex.exec(header)) !== null) {
      const ip = match[1];
      if (isValidIPv4(ip) && !isPrivateIP(ip) && !seen.has(ip)) {
        seen.add(ip);
        hops.push({ hopIndex: hops.length + 1, ip, rawHeader: header });
      }
    }
    ipRegex.lastIndex = 0; // reset regex state between iterations
  }

  return hops;
}

// ─── GEO-IP LOOKUP ───────────────────────────────────────────
// Uses ip-api.com batch endpoint (free, no key needed, up to 100 IPs/batch).

async function geoLookupBatch(ips) {
  if (ips.length === 0) return [];

  // ip-api batch: POST https://ip-api.com/batch
  const body = ips.map(ip => ({
    query:  ip,
    fields: 'status,message,country,countryCode,regionName,city,isp,org,lat,lon,query,timezone',
  }));

  try {
    const { data } = await axios.post('http://ip-api.com/batch', body, {
      timeout: 8000,
      headers: { 'Content-Type': 'application/json' },
    });

    return data.map((result, idx) => {
      if (result.status === 'success') {
        return {
          ip:          result.query || ips[idx],
          country:     result.country     || 'Unknown',
          countryCode: result.countryCode || '??',
          region:      result.regionName  || '',
          city:        result.city        || 'Unknown',
          isp:         result.org || result.isp || 'Unknown',
          lat:         result.lat         ?? null,
          lon:         result.lon         ?? null,
          timezone:    result.timezone    || '',
          status:      'success',
        };
      } else {
        return {
          ip:      ips[idx],
          country: 'Lookup Failed',
          city:    result.message || 'No data',
          isp:     '',
          lat:     null,
          lon:     null,
          status:  'fail',
        };
      }
    });
  } catch (err) {
    // Fallback: try individual lookups if batch fails
    console.warn('[geo] Batch lookup failed, trying individual:', err.message);
    return Promise.all(ips.map(ip => geoLookupSingle(ip)));
  }
}

async function geoLookupSingle(ip) {
  try {
    const { data } = await axios.get(
      `http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,regionName,city,isp,org,lat,lon,timezone`,
      { timeout: 5000 }
    );
    if (data.status === 'success') {
      return {
        ip,
        country:     data.country     || 'Unknown',
        countryCode: data.countryCode || '??',
        region:      data.regionName  || '',
        city:        data.city        || 'Unknown',
        isp:         data.org || data.isp || 'Unknown',
        lat:         data.lat  ?? null,
        lon:         data.lon  ?? null,
        timezone:    data.timezone || '',
        status:      'success',
      };
    }
    return { ip, country: 'Unknown', city: 'Unknown', isp: '', lat: null, lon: null, status: 'fail' };
  } catch {
    return { ip, country: 'Lookup Failed', city: '', isp: '', lat: null, lon: null, status: 'error' };
  }
}

// ─── ROUTE: POST /analyze ────────────────────────────────────

app.post('/analyze', async (req, res) => {
  try {
    const { headers: rawHeaders } = req.body;

    if (!rawHeaders || typeof rawHeaders !== 'string' || rawHeaders.trim().length === 0) {
      return res.status(400).json({ error: 'No email headers provided.' });
    }

    // 1. Parse hops from Received headers
    const rawHops = extractHopIPs(rawHeaders);

    if (rawHops.length === 0) {
      return res.status(422).json({
        error: 'No public IP addresses found in the Received headers. Make sure you paste full raw email headers.',
        hops: [],
      });
    }

    // 2. Geo-lookup all IPs in one batch request
    const ips     = rawHops.map(h => h.ip);
    const geoData = await geoLookupBatch(ips);

    // 3. Merge hop metadata with geo data
    const hops = rawHops.map((hop, idx) => ({
      hopNumber: hop.hopIndex,
      ip:        hop.ip,
      ...geoData[idx],
      rawHeader: hop.rawHeader,
    }));

    // 4. Extract basic header metadata for UI display
    const subjectMatch  = rawHeaders.match(/^Subject:\s*(.+)$/im);
    const fromMatch     = rawHeaders.match(/^From:\s*(.+)$/im);
    const toMatch       = rawHeaders.match(/^To:\s*(.+)$/im);
    const dateMatch     = rawHeaders.match(/^Date:\s*(.+)$/im);
    const messageIdMatch = rawHeaders.match(/^Message-ID:\s*(.+)$/im);

    const meta = {
      subject:   subjectMatch?.[1]?.trim()   || null,
      from:      fromMatch?.[1]?.trim()       || null,
      to:        toMatch?.[1]?.trim()         || null,
      date:      dateMatch?.[1]?.trim()       || null,
      messageId: messageIdMatch?.[1]?.trim()  || null,
      totalHops: hops.length,
    };

    return res.json({ hops, meta });

  } catch (err) {
    console.error('[/analyze] Error:', err.message);
    return res.status(500).json({ error: 'Internal server error: ' + err.message });
  }
});

// ─── HEALTH CHECK ────────────────────────────────────────────

app.get('/health', (_, res) => res.json({ status: 'ok', time: new Date().toISOString() }));

// ─── START ───────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`\n  Email Path Visualizer Backend`);
  console.log(`  Listening on http://localhost:${PORT}`);
  console.log(`  POST /analyze — parse & geolocate email hops\n`);
});
