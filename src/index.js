import puppeteer from "puppeteer";

// ── Config ──────────────────────────────────────────────
const GATEWAY_URL = process.env.GATEWAY_URL;
const WORKER_API_KEY = process.env.WORKER_API_KEY;
const SCANNER_ID = process.env.SCANNER_ID || "scanner-gateway";
const POLL_INTERVAL_MS = Number(process.env.POLL_INTERVAL_MS) || 5000;
const SCAN_TIMEOUT_MS = Number(process.env.SCAN_TIMEOUT_MS) || 30000;

if (!GATEWAY_URL || !WORKER_API_KEY) {
  console.error("❌ GATEWAY_URL and WORKER_API_KEY env vars are required");
  process.exit(1);
}

// ── Gateway helper ──────────────────────────────────────
async function gateway(body) {
  const res = await fetch(GATEWAY_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-worker-key": WORKER_API_KEY,
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Gateway ${res.status}: ${text}`);
  }
  return res.json();
}

// ── Security checks ─────────────────────────────────────
function checkHeaders(headers) {
  const findings = [];
  const checks = [
    { header: "strict-transport-security", title: "Missing HSTS Header", severity: "HIGH", type: "header_missing", remediation: "Add Strict-Transport-Security header with max-age of at least 31536000." },
    { header: "x-content-type-options", title: "Missing X-Content-Type-Options", severity: "MEDIUM", type: "header_missing", remediation: "Add X-Content-Type-Options: nosniff header." },
    { header: "x-frame-options", title: "Missing X-Frame-Options", severity: "MEDIUM", type: "header_missing", remediation: "Add X-Frame-Options: DENY or SAMEORIGIN header." },
    { header: "content-security-policy", title: "Missing Content-Security-Policy", severity: "HIGH", type: "header_missing", remediation: "Implement a Content Security Policy header." },
    { header: "x-xss-protection", title: "Missing X-XSS-Protection", severity: "LOW", type: "header_missing", remediation: "Add X-XSS-Protection: 1; mode=block header." },
    { header: "referrer-policy", title: "Missing Referrer-Policy", severity: "LOW", type: "header_missing", remediation: "Add Referrer-Policy: strict-origin-when-cross-origin header." },
    { header: "permissions-policy", title: "Missing Permissions-Policy", severity: "LOW", type: "header_missing", remediation: "Add Permissions-Policy header to control browser features." },
  ];

  for (const check of checks) {
    if (!headers[check.header]) {
      findings.push({
        type: check.type,
        severity: check.severity,
        title: check.title,
        description: `The ${check.header} header is not set.`,
        location: check.header,
        remediation: check.remediation,
      });
    }
  }

  // Check for Server header leaking info
  if (headers["server"]) {
    findings.push({
      type: "info_disclosure",
      severity: "INFO",
      title: "Server Header Information Disclosure",
      description: `Server header reveals: ${headers["server"]}`,
      location: "server",
      remediation: "Remove or obfuscate the Server header to prevent information disclosure.",
    });
  }

  return findings;
}

function checkCookies(cookies) {
  const findings = [];
  for (const cookie of cookies) {
    if (!cookie.secure) {
      findings.push({
        type: "insecure_cookie",
        severity: "MEDIUM",
        title: `Cookie "${cookie.name}" without Secure flag`,
        description: `Cookie "${cookie.name}" is not marked as Secure.`,
        location: cookie.name,
        remediation: "Set the Secure flag on all cookies.",
      });
    }
    if (!cookie.httpOnly && cookie.name.toLowerCase().includes("session")) {
      findings.push({
        type: "insecure_cookie",
        severity: "HIGH",
        title: `Session cookie "${cookie.name}" without HttpOnly`,
        description: `Session cookie "${cookie.name}" is accessible via JavaScript.`,
        location: cookie.name,
        remediation: "Set the HttpOnly flag on session cookies.",
      });
    }
  }
  return findings;
}

async function checkMixedContent(page) {
  const findings = [];
  const mixed = await page.evaluate(() => {
    const insecure = [];
    document.querySelectorAll("img, script, link, iframe, video, audio, source").forEach((el) => {
      const src = el.src || el.href;
      if (src && src.startsWith("http://")) {
        insecure.push({ tag: el.tagName, src });
      }
    });
    return insecure;
  });

  for (const item of mixed) {
    findings.push({
      type: "mixed_content",
      severity: "MEDIUM",
      title: `Mixed content: ${item.tag} loaded over HTTP`,
      description: `${item.tag} element loads resource over HTTP: ${item.src}`,
      location: item.src,
      remediation: "Serve all resources over HTTPS.",
    });
  }
  return findings;
}

async function checkForms(page) {
  const findings = [];
  const forms = await page.evaluate(() => {
    return Array.from(document.querySelectorAll("form")).map((f) => ({
      action: f.action,
      method: f.method,
      hasPassword: !!f.querySelector('input[type="password"]'),
      autocomplete: f.autocomplete,
    }));
  });

  for (const form of forms) {
    if (form.action && form.action.startsWith("http://")) {
      findings.push({
        type: "insecure_form",
        severity: "CRITICAL",
        title: "Form submits over HTTP",
        description: `Form action uses HTTP: ${form.action}`,
        location: form.action,
        remediation: "Change form action to use HTTPS.",
      });
    }
    if (form.hasPassword && form.autocomplete !== "off") {
      findings.push({
        type: "form_security",
        severity: "LOW",
        title: "Password form allows autocomplete",
        description: "A form with a password field has autocomplete enabled.",
        location: form.action || "inline form",
        remediation: "Add autocomplete=\"off\" to password forms.",
      });
    }
  }
  return findings;
}

function calculateScore(findings) {
  let score = 100;
  const penalties = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };
  for (const f of findings) {
    score -= penalties[f.severity] || 0;
  }
  return Math.max(0, Math.min(100, score));
}

// ── Scan a single URL ───────────────────────────────────
async function scanUrl(browser, url, sessionCookies) {
  const startTime = Date.now();
  const page = await browser.newPage();
  await page.setUserAgent(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
  );

  try {
    // Set session cookies if provided
    if (sessionCookies && sessionCookies.length > 0) {
      for (const sc of sessionCookies) {
        try {
          const parsed = JSON.parse(sc.cookies_encrypted);
          if (Array.isArray(parsed)) {
            await page.setCookie(...parsed);
          }
        } catch {}
      }
    }

    // Capture response headers
    let responseHeaders = {};
    page.on("response", (res) => {
      if (res.url() === url || res.url() === url + "/") {
        responseHeaders = res.headers();
      }
    });

    await page.goto(url, { waitUntil: "networkidle2", timeout: SCAN_TIMEOUT_MS });
    const pageTitle = await page.title();

    // Run all checks
    const findings = [
      ...checkHeaders(responseHeaders),
      ...checkCookies(await page.cookies()),
      ...(await checkMixedContent(page)),
      ...(await checkForms(page)),
    ];

    const score = calculateScore(findings);
    const durationMs = Date.now() - startTime;

    return { score, findings, pageTitle, durationMs, metadata: { headers_checked: true, cookies_checked: true } };
  } finally {
    await page.close();
  }
}

// ── Main loop ───────────────────────────────────────────
async function main() {
  console.log("🚀 SecureScan Worker starting...");
  console.log(`   Gateway: ${GATEWAY_URL}`);
  console.log(`   Scanner ID: ${SCANNER_ID}`);

  const browser = await puppeteer.launch({
    headless: "new",
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
  });

  console.log("✅ Browser launched");

  // Heartbeat loop
  const heartbeat = setInterval(async () => {
    try {
      const pages = await browser.pages();
      await gateway({ action: "heartbeat", p_scanner_id: SCANNER_ID, p_pool_size: 1, p_active: Math.max(0, pages.length - 1) });
    } catch (err) {
      console.error("❌ Heartbeat error:", err.message);
    }
  }, 30000);

  // Send initial heartbeat
  await gateway({ action: "heartbeat", p_scanner_id: SCANNER_ID, p_pool_size: 1, p_active: 0 });
  console.log("💓 Initial heartbeat sent");

  // Poll loop
  while (true) {
    try {
      const jobs = await gateway({ action: "dequeue" });

      if (!jobs || jobs.length === 0) {
        await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
        continue;
      }

      for (const job of jobs) {
        console.log(`🔍 Scanning ${job.url} (job: ${job.job_id})`);

        try {
          // Get session cookies if needed
          let sessionCookies = [];
          if (job.session_id) {
            sessionCookies = await gateway({ action: "get_session_cookies", p_session_id: job.session_id });
          }

          const result = await scanUrl(browser, job.url, sessionCookies);

          await gateway({
            action: "complete",
            p_job_id: job.job_id,
            p_scan_id: job.scan_id,
            p_score: result.score,
            p_duration_ms: result.durationMs,
            p_page_title: result.pageTitle,
            p_findings: result.findings,
            p_metadata: result.metadata,
          });

          console.log(`✅ Completed ${job.url} — Score: ${result.score}, Findings: ${result.findings.length}`);
        } catch (err) {
          console.error(`❌ Scan failed for ${job.url}:`, err.message);
          await gateway({
            action: "fail",
            p_job_id: job.job_id,
            p_scan_id: job.scan_id,
            p_error: err.message,
          });
        }
      }
    } catch (err) {
      console.error("❌ Poll error:", err.message);
      await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
    }
  }
}

main().catch((err) => {
  console.error("💀 Fatal error:", err);
  process.exit(1);
});
