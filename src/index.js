const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function computeSriHashes(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const [b256, b384, b512] = await Promise.all([
    crypto.subtle.digest('SHA-256', data),
    crypto.subtle.digest('SHA-384', data),
    crypto.subtle.digest('SHA-512', data)
  ]);
  return {
    bytes: data.byteLength,
    sha256: 'sha256-' + toBase64(b256),
    sha384: 'sha384-' + toBase64(b384),
    sha512: 'sha512-' + toBase64(b512)
  };
}

function verifyIntegrityString(integrityStr, computed) {
  if (!integrityStr || !integrityStr.trim()) return null;
  const tokens = integrityStr.trim().split(/\s+/);
  const checks = tokens.map((token) => {
    const match = token.match(/^(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)$/);
    if (!match) {
      return { token, algorithm: 'unknown', validFormat: false, matched: false };
    }
    const algo = match[1];
    const expected = computed[algo];
    return {
      token,
      algorithm: algo,
      validFormat: true,
      matched: token === expected
    };
  });
  const anyMatch = checks.some((c) => c.matched);
  return { verified: anyMatch, tokens: checks };
}

function escapeAttr(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function parseAttributes(tagStr) {
  const attrs = {};
  const re = /([a-zA-Z0-9:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(tagStr)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : (m[4] !== undefined ? m[4] : ''));
    attrs[name] = val;
  }
  return attrs;
}

function auditHtmlTags(html) {
  const findings = [];
  const tagRe = /<(script|link)\b([^>]*)>/gi;
  let match;
  let totalExternal = 0;
  let protectedCount = 0;

  while ((match = tagRe.exec(html)) !== null) {
    const tagName = match[1].toLowerCase();
    const attrs = parseAttributes(match[2]);
    const url = tagName === 'script' ? attrs.src : attrs.href;
    const rel = (attrs.rel || '').toLowerCase();

    if (tagName === 'link' && !['stylesheet', 'preload', 'modulepreload'].includes(rel)) {
      continue;
    }
    if (!url) continue;

    const isExternal = /^https?:\/\//i.test(url) || url.startsWith('//');
    if (!isExternal) continue;

    totalExternal++;
    const integrity = attrs.integrity || '';
    const crossorigin = attrs.crossorigin;
    const issues = [];
    let severity = 'pass';

    if (!integrity) {
      issues.push('Missing integrity attribute (vulnerable to CDN compromise)');
      severity = 'high';
    } else {
      const tokens = integrity.trim().split(/\s+/);
      const validTokens = tokens.filter((t) => /^(sha256|sha384|sha512)-[A-Za-z0-9+/=]{43,88}$/.test(t));
      if (validTokens.length === 0) {
        issues.push('Malformed or unsupported SRI hash format');
        severity = 'high';
      } else if (validTokens.every((t) => t.startsWith('sha256-'))) {
        issues.push('Uses SHA-256 only; SHA-384 or SHA-512 is recommended');
        if (severity === 'pass') severity = 'warn';
      }
    }

    if (crossorigin === undefined) {
      issues.push('Missing crossorigin="anonymous" attribute (required for CORS SRI verification)');
      if (severity === 'pass') severity = 'medium';
    } else if (crossorigin !== '' && crossorigin.toLowerCase() !== 'anonymous' && crossorigin.toLowerCase() !== 'use-credentials') {
      issues.push('Invalid crossorigin value: ' + crossorigin);
      if (severity === 'pass') severity = 'warn';
    }

    if (url.startsWith('http://')) {
      issues.push('Loaded over plaintext HTTP instead of HTTPS');
      severity = 'high';
    }

    if (issues.length === 0) {
      protectedCount++;
    }

    findings.push({
      tag: tagName,
      url,
      integrity: integrity || null,
      crossorigin: crossorigin !== undefined ? (crossorigin || 'anonymous') : null,
      severity,
      issues
    });
  }

  const score = totalExternal === 0 ? 100 : Math.round((protectedCount / totalExternal) * 100);
  return {
    totalExternal,
    protectedCount,
    unprotectedCount: totalExternal - protectedCount,
    score,
    findings
  };
}

const APP_HTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SRI Forge — Subresource Integrity Hash & Tag Auditor</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-2: #1a2333;
      --border: #263248;
      --text: #e6edf7;
      --muted: #93a4be;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f8;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #059669;
      --warn: #d97706;
      --err: #dc2626;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      width: 100%;
      max-width: 960px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 20px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 4px 0 0;
      font-size: 0.88rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 14px;
      border-radius: 8px;
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      transition: border-color 0.15s, background 0.15s;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      color: #08101c;
      border-color: var(--accent);
    }
    .btn-primary:hover { opacity: 0.92; }
    .tabs {
      display: flex;
      gap: 8px;
      margin-bottom: 16px;
      flex-wrap: wrap;
    }
    .tab {
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
      font-weight: 600;
      font-size: 0.88rem;
      cursor: pointer;
    }
    .tab.active {
      background: var(--surface-2);
      color: var(--accent);
      border-color: var(--accent);
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
    }
    label {
      display: block;
      font-size: 0.84rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 6px;
    }
    textarea, input, select {
      width: 100%;
      max-width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-family: var(--mono);
      font-size: 0.84rem;
    }
    textarea { min-height: 120px; resize: vertical; }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 12px;
      margin-top: 12px;
    }
    @media (min-width: 640px) {
      .grid-2 { grid-template-columns: 1fr 1fr; }
    }
    .actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 14px;
    }
    .hash-row {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 10px;
    }
    .hash-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .b-ok { background: rgba(52, 211, 153, 0.16); color: var(--ok); }
    .b-warn { background: rgba(251, 191, 36, 0.16); color: var(--warn); }
    .b-err { background: rgba(248, 113, 113, 0.16); color: var(--err); }
    code, pre {
      font-family: var(--mono);
      font-size: 0.8rem;
      word-break: break-all;
      white-space: pre-wrap;
      margin: 0;
    }
    .hidden { display: none; }
    .stat-row {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }
    .stat {
      flex: 1 1 120px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .stat .k { font-size: 0.75rem; color: var(--muted); }
    .stat .v { font-size: 1.25rem; font-weight: 700; }
    footer {
      margin-top: 24px;
      font-size: 0.8rem;
      color: var(--muted);
      text-align: center;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>SRI Forge</h1>
        <p>Subresource Integrity (SHA-256 / 384 / 512) Hash Generator &amp; HTML Tag Auditor</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Light Mode</button>
    </header>

    <div class="tabs" role="tablist">
      <button class="tab active" id="tabHash" type="button">Hash &amp; Verify Payload</button>
      <button class="tab" id="tabAudit" type="button">Audit HTML Tags</button>
    </div>

    <section id="panelHash" class="card">
      <label for="payloadInput">Script or Stylesheet Payload (raw UTF-8 content)</label>
      <textarea id="payloadInput" placeholder="Paste JS or CSS content here..."></textarea>

      <div class="grid-2">
        <div>
          <label for="resourceUrl">CDN URL (for generated HTML tag)</label>
          <input id="resourceUrl" type="text" value="https://cdn.example.com/lib/v1.4.2/app.min.js">
        </div>
        <div>
          <label for="tagType">HTML Tag Type</label>
          <select id="tagType">
            <option value="script">&lt;script&gt; (JavaScript)</option>
            <option value="style">&lt;link rel=&quot;stylesheet&quot;&gt; (CSS)</option>
          </select>
        </div>
      </div>

      <div style="margin-top:12px;">
        <label for="verifyInput">Optional: Verify Existing integrity=&quot;...&quot; Attribute</label>
        <input id="verifyInput" type="text" placeholder="e.g. sha384-...">
      </div>

      <div class="actions">
        <button id="computeBtn" class="btn btn-primary" type="button">Compute SRI Hashes</button>
        <button id="sampleJsBtn" class="btn" type="button">Load Sample JS</button>
      </div>

      <div id="hashOutput" class="hidden" style="margin-top:16px;"></div>
    </section>

    <section id="panelAudit" class="card hidden">
      <label for="htmlInput">Paste HTML &lt;head&gt; or Document Snippet</label>
      <textarea id="htmlInput" placeholder="<script src=&quot;https://cdn.example.com/app.js&quot;></script>"></textarea>

      <div class="actions">
        <button id="auditBtn" class="btn btn-primary" type="button">Audit External Tags</button>
        <button id="sampleHtmlBtn" class="btn" type="button">Load Sample HTML</button>
      </div>

      <div id="auditOutput" class="hidden" style="margin-top:16px;"></div>
    </section>

    <footer>
      Powered by Web Crypto API on Cloudflare Workers &middot; Endpoints: <code>POST /api/hash</code>, <code>POST /api/audit-html</code>, <code>GET /health</code>
    </footer>
  </div>

  <script>
    (function () {
      const root = document.documentElement;
      const themeBtn = document.getElementById('themeBtn');
      themeBtn.addEventListener('click', function () {
        const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
      });

      const tabHash = document.getElementById('tabHash');
      const tabAudit = document.getElementById('tabAudit');
      const panelHash = document.getElementById('panelHash');
      const panelAudit = document.getElementById('panelAudit');

      tabHash.addEventListener('click', function () {
        tabHash.classList.add('active');
        tabAudit.classList.remove('active');
        panelHash.classList.remove('hidden');
        panelAudit.classList.add('hidden');
      });
      tabAudit.addEventListener('click', function () {
        tabAudit.classList.add('active');
        tabHash.classList.remove('active');
        panelAudit.classList.remove('hidden');
        panelHash.classList.add('hidden');
      });

      function esc(s) {
        return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }

      document.getElementById('sampleJsBtn').addEventListener('click', function () {
        document.getElementById('payloadInput').value = 'console.log("SRI Forge integrity verified");\nexport const version = "1.4.2";';
        document.getElementById('verifyInput').value = '';
      });

      document.getElementById('sampleHtmlBtn').addEventListener('click', function () {
        document.getElementById('htmlInput').value = [
          '<link rel="stylesheet" href="https://cdn.example.com/ui.min.css" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous">',
          '<script src="https://cdn.example.com/analytics.js"></script>',
          '<script src="http://legacy.cdn.example.com/old.js" integrity="sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="></script>'
        ].join('\n');
      });

      document.getElementById('computeBtn').addEventListener('click', async function () {
        const content = document.getElementById('payloadInput').value;
        const url = document.getElementById('resourceUrl').value;
        const tagType = document.getElementById('tagType').value;
        const verifyIntegrity = document.getElementById('verifyInput').value;
        const out = document.getElementById('hashOutput');
        out.classList.remove('hidden');
        out.innerHTML = '<div class="hash-row">Computing Web Crypto digests...</div>';
        try {
          const res = await fetch('/api/hash', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content, url, tagType, verifyIntegrity })
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Request failed');
          let html = '';
          if (data.verification) {
            const v = data.verification;
            html += '<div class="hash-row"><div class="hash-head"><strong>Integrity Verification</strong><span class="badge ' + (v.verified ? 'b-ok' : 'b-err') + '">' + (v.verified ? 'MATCHED' : 'MISMATCH') + '</span></div><code>' + esc(verifyIntegrity) + '</code></div>';
          }
          html += '<div class="hash-row"><div class="hash-head"><strong>SHA-384 (Recommended)</strong><span class="badge b-ok">' + data.bytes + ' bytes</span></div><code>' + esc(data.sha384) + '</code></div>';
          html += '<div class="hash-row"><div class="hash-head"><strong>SHA-512</strong></div><code>' + esc(data.sha512) + '</code></div>';
          html += '<div class="hash-row"><div class="hash-head"><strong>SHA-256</strong></div><code>' + esc(data.sha256) + '</code></div>';
          html += '<div class="hash-row"><div class="hash-head"><strong>Ready-to-Paste HTML Tag</strong></div><pre>' + esc(data.htmlTag) + '</pre></div>';
          html += '<div class="hash-row"><div class="hash-head"><strong>CSP Hash Source</strong></div><code>' + esc(data.cspSource) + '</code></div>';
          out.innerHTML = html;
        } catch (err) {
          out.innerHTML = '<div class="hash-row"><span class="badge b-err">Error</span> <code>' + esc(err.message) + '</code></div>';
        }
      });

      document.getElementById('auditBtn').addEventListener('click', async function () {
        const html = document.getElementById('htmlInput').value;
        const out = document.getElementById('auditOutput');
        out.classList.remove('hidden');
        out.innerHTML = '<div class="hash-row">Auditing external tags...</div>';
        try {
          const res = await fetch('/api/audit-html', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ html })
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Audit failed');
          let markup = '<div class="stat-row">' +
            '<div class="stat"><div class="k">SRI Score</div><div class="v">' + data.score + '%</div></div>' +
            '<div class="stat"><div class="k">External Tags</div><div class="v">' + data.totalExternal + '</div></div>' +
            '<div class="stat"><div class="k">Protected</div><div class="v">' + data.protectedCount + '</div></div>' +
            '</div>';
          if (data.findings.length === 0) {
            markup += '<div class="hash-row">No external &lt;script&gt; or stylesheet &lt;link&gt; tags found.</div>';
          } else {
            data.findings.forEach(function (f) {
              const cls = f.severity === 'pass' ? 'b-ok' : (f.severity === 'high' ? 'b-err' : 'b-warn');
              markup += '<div class="hash-row"><div class="hash-head"><strong>&lt;' + esc(f.tag) + '&gt;</strong><span class="badge ' + cls + '">' + esc(f.severity) + '</span></div>';
              markup += '<code>' + esc(f.url) + '</code>';
              if (f.issues.length > 0) {
                markup += '<ul style="margin:8px 0 0;padding-left:18px;font-size:0.84rem;">' + f.issues.map(function (i) { return '<li>' + esc(i) + '</li>'; }).join('') + '</ul>';
              } else {
                markup += '<div style="margin-top:6px;font-size:0.82rem;color:var(--ok);">Valid SRI hash and crossorigin attribute present.</div>';
              }
              markup += '</div>';
            });
          }
          out.innerHTML = markup;
        } catch (err) {
          out.innerHTML = '<div class="hash-row"><span class="badge b-err">Error</span> <code>' + esc(err.message) + '</code></div>';
        }
      });
    })();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'GET' && pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'GET' && pathname === '/') {
      return htmlResponse(APP_HTML);
    }

    if (request.method === 'POST' && pathname === '/api/hash') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }
      const content = typeof body.content === 'string' ? body.content : '';
      const tagType = body.tagType === 'style' ? 'style' : 'script';
      const resourceUrl = typeof body.url === 'string' && body.url.trim() ? body.url.trim() : 'https://cdn.example.com/resource.js';
      const computed = await computeSriHashes(content);
      const verification = verifyIntegrityString(body.verifyIntegrity, computed);
      const htmlTag = tagType === 'style'
        ? '<link rel="stylesheet" href="' + escapeAttr(resourceUrl) + '" integrity="' + computed.sha384 + '" crossorigin="anonymous">'
        : '<script src="' + escapeAttr(resourceUrl) + '" integrity="' + computed.sha384 + '" crossorigin="anonymous"></script>';
      const cspSource = "'" + computed.sha384 + "'";
      return jsonResponse({
        ...computed,
        verification,
        htmlTag,
        cspSource
      });
    }

    if (request.method === 'POST' && pathname === '/api/audit-html') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }
      const html = typeof body.html === 'string' ? body.html : '';
      const report = auditHtmlTags(html);
      return jsonResponse(report);
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};