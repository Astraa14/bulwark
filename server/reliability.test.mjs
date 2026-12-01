import test from "node:test";
import assert from "node:assert/strict";

process.env.BULWARK_ENCRYPTION_KEY = process.env.BULWARK_ENCRYPTION_KEY || "bulwark-test-encryption-key";

const { scanSite } = await import("./worker.mjs");
const { createApp } = await import("./app.mjs");
const { encrypt } = await import("./crypto.mjs");
const { reclaimStuckPlatformJobs } = await import("./platform-scans.mjs");
const { completedCheckGroups, resolvePartialScanFindings } = await import("./check-groups.mjs");
const {
  checkUptime,
  discoverShadowSubdomains,
  runChecks,
  rdapBaseUrl,
  resetRdapBootstrapCache,
} = await import("./checks.mjs");
const { fileScanPriority, scanGitHubRepo, scanMarkupScriptSupplyChain, scanVibeCodeFootguns } =
  await import("./github.mjs");
const { normalizeCheckResults, scanOutcomeSummary, isShipBlocker, siteHealth } = await import(
  "../src/lib/scanOutcomes.ts"
);
const {
  findingBelongsToSite,
  normalizeRepoFullName,
  parseSiteBindings,
  resolveSiteLinkedAssets,
  serializeSiteBindings,
} = await import("../src/lib/siteBindings.ts");
const { exposureWindowLabel, getContainmentPlaybook } = await import(
  "../src/lib/containmentPlaybook.ts"
);
const {
  normalizeBackendConnectionInput,
  scanConvexDeployment,
  scanFirebaseProject,
  scanPocketBaseProject,
} = await import("./backends.mjs");
const {
  buildCorrelatedAssetInventory,
  buildOwaspControlMatrix,
  computePostureGrade,
} = await import("../src/lib/compliance.ts");
const { detectUnconnectedBackends, findCorrelatedFindings } = await import(
  "../src/lib/correlation.ts"
);
const { buildFixPrompt } = await import("../src/lib/fixPrompt.ts");
const { createFakeDb } = await import("./test-support/fake-db.mjs");
const { createGitHubFetch } = await import("./test-support/github-fixtures.mjs");

const SITE_ID = "77777777-7777-4777-8777-777777777777";
const CTX = { owner: "octo", repo: "app", commitSha: "a".repeat(40) };

function site() {
  return {
    id: SITE_ID,
    user_id: "user-a",
    domain: "example.com",
    scan_interval_minutes: 60,
    page_sample: null,
    next_scan_at: "2026-01-01T00:00:00.000Z",
  };
}

function checksResult(overrides = {}) {
  return {
    status: "completed",
    httpStatus: 200,
    responseMs: 5,
    checksTotal: 1,
    checksPassed: 1,
    checksErrored: 0,
    checksSkipped: 0,
    checkResults: {},
    findings: [],
    coverage: {},
    defacementSimilarity: 1,
    pageSample: null,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Scan identity: manual scans never collide with scheduled slots
// ---------------------------------------------------------------------------

test("manual scans always get a fresh scan id and idempotency key", async () => {
  const calls = [];
  const db = createFakeDb({
    tables: { findings: [] },
    rpcHandlers: {
      persist_scan_result: (args) => {
        calls.push(args);
        return { data: args.p_scan_id, error: null };
      },
    },
  });
  const runChecksStub = async () => checksResult();

  await scanSite(db, site(), { runChecks: runChecksStub });
  await scanSite(db, site(), { runChecks: runChecksStub, manual: true });
  await scanSite(db, site(), { runChecks: runChecksStub, manual: true });

  const [scheduled, manualA, manualB] = calls;
  assert.notEqual(manualA.p_scan_id, scheduled.p_scan_id);
  assert.notEqual(manualA.p_idempotency_key, scheduled.p_idempotency_key);
  assert.notEqual(manualA.p_scan_id, manualB.p_scan_id);
  assert.notEqual(manualA.p_idempotency_key, manualB.p_idempotency_key);
});

test("website scans persist a structured per-check list when available", async () => {
  const calls = [];
  const db = createFakeDb({
    tables: { findings: [] },
    rpcHandlers: {
      persist_scan_result: (args) => {
        calls.push(args);
        return { data: args.p_scan_id, error: null };
      },
    },
  });
  const list = [{ key: "tls", label: "TLS certificate", status: "pass", complete: true }];
  await scanSite(db, site(), {
    runChecks: async () => checksResult({ checkResults: { tls: "pass" }, checkResultsList: list }),
  });
  assert.deepEqual(calls[0].p_check_results, list);
});

// ---------------------------------------------------------------------------
// Partial scans resolve fixed findings in checks that completed
// ---------------------------------------------------------------------------

test("partial website scan resolves fixed findings only in completed check groups", async () => {
  const db = createFakeDb({
    tables: {
      findings: [
        { id: "f-hsts", site_id: SITE_ID, user_id: "user-a", check_key: "header_hsts", affected_resource: null, status: "open" },
        { id: "f-csp", site_id: SITE_ID, user_id: "user-a", check_key: "header_csp", affected_resource: null, status: "open" },
        { id: "f-dns", site_id: SITE_ID, user_id: "user-a", check_key: "dns_no_spf", affected_resource: null, status: "open" },
        { id: "f-other", site_id: "other-site", user_id: "user-a", check_key: "header_hsts", affected_resource: null, status: "open" },
      ],
    },
    rpcHandlers: { persist_scan_result: (args) => ({ data: args.p_scan_id, error: null }) },
  });

  const out = await scanSite(db, site(), {
    runChecks: async () =>
      checksResult({
        status: "partial",
        checksErrored: 1,
        checkResults: { security_headers: "finding", dns: "error" },
        findings: [{ check_key: "header_csp", title: "Missing CSP", severity: "medium" }],
      }),
  });

  assert.equal(out.status, "partial");
  const byId = Object.fromEntries(db.tables.get("findings").map((f) => [f.id, f.status]));
  assert.equal(byId["f-hsts"], "resolved", "fixed HSTS finding resolves (security_headers completed)");
  assert.equal(byId["f-csp"], "open", "still-observed CSP finding stays open");
  assert.equal(byId["f-dns"], "open", "DNS errored, so its finding is untouched");
  assert.equal(byId["f-other"], "open", "other sites are never touched");
});

test("partial Supabase scan resolves a fixed public bucket even when RLS is not checked", async () => {
  const db = createFakeDb({
    tables: {
      findings: [
        { id: "b1", user_id: "user-a", platform: "supabase", connection_id: "c1", resource: "proj", check_key: "supabase_public_storage", affected_resource: "storage:avatars", status: "open" },
        { id: "r1", user_id: "user-a", platform: "supabase", connection_id: "c1", resource: "proj", check_key: "supabase_table_no_rls", affected_resource: "table:todos", status: "open" },
      ],
    },
  });
  const resolved = await resolvePartialScanFindings(db, {
    userId: "user-a",
    platform: "supabase",
    connectionId: "c1",
    resource: "proj",
    checkResults: [
      { key: "storage", status: "pass", complete: true },
      { key: "rls", status: "not_checked", complete: false },
    ],
    findings: [],
  });
  assert.equal(resolved, 1);
  const byId = Object.fromEntries(db.tables.get("findings").map((f) => [f.id, f.status]));
  assert.equal(byId.b1, "resolved");
  assert.equal(byId.r1, "open");
});

test("truncated GitHub scans never resolve file-level findings", () => {
  const groups = completedCheckGroups({
    platform: "github",
    checkResults: [
      { key: "secrets", status: "pass", complete: true },
      { key: "commit_history", status: "pass", complete: true },
      { key: "dependencies", status: "pass", complete: true },
    ],
    coverage: { scanTruncated: true },
  });
  assert.deepEqual([...groups], ["commit_history"]);
});

// ---------------------------------------------------------------------------
// Reopened findings alert again
// ---------------------------------------------------------------------------

test("a regressed (previously resolved) website finding is reported as reopened", async () => {
  const db = createFakeDb({
    tables: {
      findings: [
        {
          id: "old",
          site_id: SITE_ID,
          user_id: "user-a",
          check_key: "exposed_env",
          affected_resource: null,
          status: "resolved",
          first_seen_at: "2025-01-01T00:00:00.000Z",
        },
      ],
      user_settings: [],
    },
    rpcHandlers: {
      persist_scan_result: (args, fake) => {
        const rows = fake.tables.get("findings");
        const prior = rows.find((r) => r.id === "old");
        Object.assign(prior, { status: "open", scan_id: args.p_scan_id });
        rows.push({
          id: "new",
          site_id: SITE_ID,
          user_id: "user-a",
          check_key: "header_csp",
          affected_resource: null,
          status: "open",
          scan_id: args.p_scan_id,
          first_seen_at: args.p_finished_at,
        });
        return { data: args.p_scan_id, error: null };
      },
    },
  });

  const out = await scanSite(db, site(), {
    runChecks: async () =>
      checksResult({
        findings: [
          { check_key: "exposed_env", title: "Exposed .env", severity: "critical" },
          { check_key: "header_csp", title: "Missing CSP", severity: "medium" },
        ],
      }),
  });
  assert.equal(out.newFindings, 1);
  assert.equal(out.reopenedFindings, 1);
});

// ---------------------------------------------------------------------------
// Website detectors
// ---------------------------------------------------------------------------

test("detects subdomain takeover via dangling CNAME and short HSTS max-age", async () => {
  const originalFetch = global.fetch;
  global.fetch = async (input) => {
    const url = String(input);
    if (url === "https://www.example.com/") {
      return new Response("<html><body>404 There isn't a GitHub Pages site here.</body></html>", {
        status: 404,
        headers: {
          "content-type": "text/html",
          "strict-transport-security": "max-age=0",
          "content-security-policy": "default-src 'self'; frame-ancestors *",
        },
      });
    }
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const parsed = new URL(url);
      if (parsed.searchParams.get("type") === "CNAME" && parsed.searchParams.get("name") === "www.example.com") {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 5, data: "old-org.github.io." }] }), {
          status: 200,
        });
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [{ data: "x" }] }), { status: 200 });
    }
    return new Response(null, { status: 404 });
  };
  try {
    const result = await runChecks("www.example.com");
    const keys = result.findings.map((f) => f.check_key);
    const takeover = result.findings.find((f) => f.check_key === "dns_dangling_cname");
    assert.ok(takeover, `expected dns_dangling_cname, got ${keys.join(", ")}`);
    assert.equal(takeover.severity, "critical");
    assert.match(takeover.evidence, /old-org\.github\.io/);
    assert.ok(keys.includes("hsts_short_max_age"));
    assert.ok(keys.includes("csp_frame_ancestors_wildcard"));
    assert.ok(Array.isArray(result.checkResultsList));
    assert.ok(result.checkResultsList.some((c) => c.key === "dns" && c.label));
  } finally {
    global.fetch = originalFetch;
  }
});

test("a live CNAME target is not reported as a takeover", async () => {
  const originalFetch = global.fetch;
  global.fetch = async (input) => {
    const url = String(input);
    if (url === "https://www.example.com/") {
      return new Response("<html><body>Docs home</body></html>", { status: 200 });
    }
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 5, data: "live-org.github.io." }] }), {
        status: 200,
      });
    }
    return new Response(null, { status: 404 });
  };
  try {
    const result = await runChecks("www.example.com");
    assert.ok(!result.findings.some((f) => f.check_key === "dns_dangling_cname"));
  } finally {
    global.fetch = originalFetch;
  }
});

test("RDAP bootstrap errors expire after 60s instead of poisoning the process", async () => {
  const originalFetch = global.fetch;
  let healthy = false;
  global.fetch = async (input) => {
    if (String(input) !== "https://data.iana.org/rdap/dns.json") throw new Error("unexpected");
    if (!healthy) throw new Error("ECONNRESET");
    return new Response(JSON.stringify({ services: [[["io"], ["https://rdap.nic.io/"]]] }), {
      status: 200,
    });
  };
  try {
    resetRdapBootstrapCache();
    assert.equal(await rdapBaseUrl("io", 1_000), null);
    healthy = true;
    assert.equal(await rdapBaseUrl("io", 30_000), null, "error stays cached briefly");
    assert.equal(await rdapBaseUrl("io", 62_000), "https://rdap.nic.io/", "recovers after TTL");
  } finally {
    resetRdapBootstrapCache();
    global.fetch = originalFetch;
  }
});

// ---------------------------------------------------------------------------
// GitHub footguns
// ---------------------------------------------------------------------------

test("flags SSRF routes that fetch a user-supplied URL", () => {
  const route = `export async function GET(req) {
  const target = new URL(req.url).searchParams.get("url");
  const res = await fetch(target);
  return new Response(await res.text());
}`;
  const out = scanVibeCodeFootguns(route, "app/api/proxy/route.ts", CTX);
  const ssrf = out.find((f) => f.check_key === "ssrf_unvalidated_fetch");
  assert.ok(ssrf);
  assert.equal(ssrf.severity, "high");

  const guarded = route.replace(
    "const res = await fetch(target);",
    "if (!allowedHosts.has(new URL(target).hostname)) throw new Error('blocked');\n  const res = await fetch(target);",
  );
  assert.ok(!scanVibeCodeFootguns(guarded, "app/api/proxy/route.ts", CTX).some((f) => f.check_key === "ssrf_unvalidated_fetch"));
});

test("flags jwt.decode without verification but not when verify is present", () => {
  const bad = `import jwt from "jsonwebtoken";
export function currentUser(req) {
  const claims = jwt.decode(req.headers.authorization.slice(7));
  return claims.sub;
}`;
  const out = scanVibeCodeFootguns(bad, "server/auth.ts", CTX);
  assert.ok(out.some((f) => f.check_key === "jwt_decode_without_verify"));

  const good = bad.replace("jwt.decode(", "jwt.verify(") + "\nconst header = jwt.decode(token, { complete: true });";
  assert.ok(!scanVibeCodeFootguns(good, "server/auth.ts", CTX).some((f) => f.check_key === "jwt_decode_without_verify"));
  assert.equal(scanVibeCodeFootguns(bad, "server/auth.test.ts", CTX).length, 0, "test files are skipped");
});

// ---------------------------------------------------------------------------
// Frontend helpers
// ---------------------------------------------------------------------------

test("legacy object check_results render as a per-check breakdown", () => {
  const list = normalizeCheckResults({ tls: "pass", dns: "error", security_headers: "finding" });
  assert.equal(list.length, 3);
  assert.equal(list.find((c) => c.key === "tls").label, "TLS certificate");
  const summary = scanOutcomeSummary({
    status: "partial",
    check_results: { tls: "pass", dns: "error", security_headers: "finding" },
    checks_total: 3,
  });
  assert.equal(summary.passed, 1);
  assert.equal(summary.error, 1);
  assert.equal(summary.finding, 1);
});

test("new high-impact checks are ship-blockers", () => {
  for (const key of ["dns_dangling_cname", "ssrf_unvalidated_fetch", "jwt_decode_without_verify"]) {
    assert.equal(isShipBlocker({ check_key: key, severity: "medium" }), true, key);
  }
});

// ---------------------------------------------------------------------------
// API: health + account deletion
// ---------------------------------------------------------------------------

async function withServer(app, fn) {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("GET /api/health reports database and encryption readiness", async () => {
  const db = createFakeDb({ tables: { sites: [] } });
  const app = createApp({ db, serveStatic: false, logger: { log() {}, error() {} } });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/api/health`);
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.ok, true);
    assert.equal(json.checks.database, "ok");
    assert.equal(json.checks.encryptionKey, "ok");
  });
});

test("DELETE /api/account requires confirmation and only removes the caller's data", async () => {
  const deletedUsers = [];
  const db = createFakeDb({
    tables: {
      sites: [
        { id: "s-a", user_id: "user-a", domain: "a.com" },
        { id: "s-b", user_id: "user-b", domain: "b.com" },
      ],
      findings: [
        { id: "f-a", user_id: "user-a" },
        { id: "f-b", user_id: "user-b" },
      ],
      github_connections: [{ id: "g-a", user_id: "user-a" }],
      api_keys: [{ id: "k-b", user_id: "user-b" }],
      profiles: [{ id: "user-a" }, { id: "user-b" }],
    },
  });
  db.auth.admin = {
    async deleteUser(id) {
      deletedUsers.push(id);
      return { error: null };
    },
  };
  const app = createApp({ db, serveStatic: false, logger: { log() {}, error() {} } });

  await withServer(app, async (base) => {
    const headers = { authorization: "Bearer token-a", "content-type": "application/json" };
    const rejected = await fetch(`${base}/api/account`, { method: "DELETE", headers, body: "{}" });
    assert.equal(rejected.status, 400);
    assert.equal(db.tables.get("sites").length, 2);

    const ok = await fetch(`${base}/api/account`, {
      method: "DELETE",
      headers,
      body: JSON.stringify({ confirm: "DELETE" }),
    });
    assert.equal(ok.status, 200);
  });

  assert.deepEqual(db.tables.get("sites").map((s) => s.id), ["s-b"]);
  assert.deepEqual(db.tables.get("findings").map((f) => f.id), ["f-b"]);
  assert.equal(db.tables.get("github_connections").length, 0);
  assert.deepEqual(db.tables.get("api_keys").map((k) => k.id), ["k-b"]);
  assert.deepEqual(db.tables.get("profiles").map((p) => p.id), ["user-b"]);
  assert.deepEqual(deletedUsers, ["user-a"]);
});

// ---------------------------------------------------------------------------
// Lazy SPA chunks, Firebase exposure, modern secrets & anti-flap uptime
// ---------------------------------------------------------------------------

test("follows lazy-loaded SPA chunks to detect leaked DB URIs, Groq keys, and open Firebase DBs", async () => {
  const originalFetch = global.fetch;
  const fakeLookup = async () => [{ address: "93.184.216.34", family: 4 }];
  const groqKey = ["gsk", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2"].join("_");
  const dbUri = ["postgresql://neondb_owner", "RealPass987654@ep-cool-sky.us-east-2.aws.neon.tech/prod"].join(":");
  const placeholderUri = "postgres://user:password@localhost:5432/mydb";

  global.fetch = async (input) => {
    const url = String(input);
    if (url === "https://example.com/") {
      return new Response(
        '<!doctype html><html><head><script type="module" src="/assets/entry.js"></script></head><body>App</body></html>',
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    if (url === "https://example.com/assets/entry.js") {
      return new Response(
        `export const loadAdmin = () => import("./admin-panel.js"); const docExample = "${placeholderUri}";`,
        { status: 200, headers: { "content-type": "application/javascript" } },
      );
    }
    if (url === "https://example.com/assets/admin-panel.js") {
      return new Response(
        `const fb = { authDomain: "vibe-fb-123.firebaseapp.com", databaseURL: "https://vibe-fb-123-default-rtdb.firebaseio.com" }; const groq = "${groqKey}"; const db = "${dbUri}";`,
        { status: 200, headers: { "content-type": "application/javascript" } },
      );
    }
    if (url === "https://vibe-fb-123-default-rtdb.firebaseio.com/.json?shallow=true") {
      return new Response(JSON.stringify({ users: true, orders: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (
      url ===
      "https://firestore.googleapis.com/v1/projects/vibe-fb-123/databases/(default)/documents/users?pageSize=1&mask.fieldPaths=__name__"
    ) {
      return new Response(
        JSON.stringify({ documents: [{ name: "projects/vibe-fb-123/databases/(default)/documents/users/u1" }] }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(null, { status: 404 });
  };

  try {
    const result = await runChecks("example.com", { lookup: fakeLookup });
    const keys = result.findings.map((f) => f.check_key);
    assert.ok(keys.includes("secret_groq"), "should detect Groq key inside lazy chunk");
    assert.ok(keys.includes("secret_database_url"), "should detect real database URI inside lazy chunk");

    const dbFindings = result.findings.filter((f) => f.check_key === "secret_database_url");
    assert.equal(dbFindings.length, 1, "placeholder localhost URI must not trigger a second finding");

    const fbFindings = result.findings.filter((f) => f.check_key === "site_firebase_open_db");
    assert.equal(fbFindings.length, 2, "should flag both open Realtime DB and open Firestore collection");
  } finally {
    global.fetch = originalFetch;
  }
});

test("two-strike uptime check recovers from a single transient failure without false outage", async () => {
  const originalFetch = global.fetch;
  let calls = 0;
  global.fetch = async () => {
    calls += 1;
    if (calls === 1) throw new Error("ETIMEDOUT");
    return new Response("<html><body>healthy</body></html>", {
      status: 200,
      headers: { "content-type": "text/html" },
    });
  };
  try {
    const out = await checkUptime("example.com", {
      retryDelayMs: 5,
      lookup: async () => [{ address: "93.184.216.34", family: 4 }],
    });
    assert.equal(out.ok, true);
    assert.equal(out.attempts, 2);
    assert.equal(calls, 2);
  } finally {
    global.fetch = originalFetch;
  }
});

test("sends an all-clear recovery alert when a site_unreachable finding clears", async () => {
  const originalFetch = global.fetch;
  const slackPayloads = [];
  const slackUrl = ["https://hooks.slack.com", "services", "T00000000", "B00000000", "XXXXXXXXXXXXXXXXXXXXXXXX"].join("/");

  global.fetch = async (input, init = {}) => {
    if (String(input) === slackUrl) {
      slackPayloads.push(JSON.parse(String(init.body)));
      return new Response("ok", { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${input}`);
  };

  try {
    const db = createFakeDb({
      tables: {
        findings: [
          {
            id: "f-down",
            site_id: SITE_ID,
            user_id: "user-a",
            check_key: "site_unreachable",
            affected_resource: null,
            status: "open",
          },
        ],
        user_settings: [
          {
            user_id: "user-a",
            alerts_enabled: true,
            slack_webhook_encrypted: encrypt(slackUrl),
            slack_min_severity: "high",
          },
        ],
        alert_deliveries: [],
      },
      rpcHandlers: {
        persist_scan_result: (args) => ({ data: args.p_scan_id, error: null }),
      },
    });

    const out = await scanSite(db, site(), {
      runChecks: async () => checksResult({ status: "completed", httpStatus: 200, responseMs: 120 }),
    });
    assert.equal(out.recovered, true);
    assert.equal(slackPayloads.length, 1);
    assert.match(slackPayloads[0].text, /RECOVERED.*example\.com/);
  } finally {
    global.fetch = originalFetch;
  }
});

test("reclaims stale running platform_scan_jobs and fails exhausted ones", async () => {
  const staleIso = new Date(Date.now() - 25 * 60_000).toISOString();
  const freshIso = new Date(Date.now() - 2 * 60_000).toISOString();
  const db = createFakeDb({
    tables: {
      platform_scan_jobs: [
        { id: "j-retry", status: "running", attempts: 2, started_at: staleIso },
        { id: "j-exhausted", status: "running", attempts: 5, started_at: staleIso },
        { id: "j-fresh", status: "running", attempts: 1, started_at: freshIso },
      ],
    },
  });

  const count = await reclaimStuckPlatformJobs(db, { staleMinutes: 15 });
  assert.equal(count, 2);
  const byId = Object.fromEntries(db.tables.get("platform_scan_jobs").map((j) => [j.id, j.status]));
  assert.equal(byId["j-retry"], "queued");
  assert.equal(byId["j-exhausted"], "failed");
  assert.equal(byId["j-fresh"], "running");
});

// ---------------------------------------------------------------------------
// GitHub priority sorting, rate-limit retry, SQL/exec injection & Firestore rules
// ---------------------------------------------------------------------------

test("fileScanPriority ranks critical configs, lockfiles, migrations, and routes ahead of UI and docs", () => {
  const unordered = [
    "docs/setup.md",
    "src/components/Button.tsx",
    "app/api/checkout/route.ts",
    "supabase/migrations/001_init.sql",
    "package-lock.json",
    "firestore.rules",
  ];
  const sorted = [...unordered].sort((a, b) => fileScanPriority(a) - fileScanPriority(b));
  assert.deepEqual(sorted, [
    "firestore.rules",
    "package-lock.json",
    "supabase/migrations/001_init.sql",
    "app/api/checkout/route.ts",
    "src/components/Button.tsx",
    "docs/setup.md",
  ]);
});

test("flags raw SQL interpolation, shell command injection, and open Firestore rules while retrying GitHub 429s", async () => {
  const fixture = createGitHubFetch({
    files: [
      {
        path: "firestore.rules",
        content: `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}`,
      },
      {
        path: "app/api/convert/route.ts",
        content: [
          'import { execSync } from "node:child_process";',
          "export async function POST(req: Request) {",
          "  const { file, email } = await req.json();",
          "  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`);",
          "  execSync(`ffmpeg -i ${file} out.mp4`);",
          "  return Response.json({ rows });",
          "}",
        ].join("\n"),
      },
    ],
  });

  let saw429 = false;
  const flakyFetch = async (input, init) => {
    if (!saw429 && String(input).includes("/git/trees/")) {
      saw429 = true;
      return new Response("rate limited", {
        status: 429,
        headers: { "retry-after": "0", "x-ratelimit-remaining": "0" },
      });
    }
    return fixture.fetchImpl(input, init);
  };

  const res = await scanGitHubRepo("ghp_faketoken1234567890", "octocat", "Hello-World", {
    fetchImpl: flakyFetch,
    osvFetchImpl: async () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
  });

  assert.equal(saw429, true);
  assert.equal(res.status, "completed");
  const keys = res.findings.map((f) => f.check_key);
  assert.ok(keys.includes("firestore_open_rules"), "should detect open Firestore rules");
  assert.ok(keys.includes("sql_raw_interpolation"), "should detect interpolated raw SQL");
  assert.ok(keys.includes("command_injection_exec"), "should detect shell command injection");
});

// ---------------------------------------------------------------------------
// SOC-inspired upgrades: Script IoCs/SRI, CT Subdomain Recon, Containment & GRC
// ---------------------------------------------------------------------------

test("detects compromised script hosts (polyfill.io / tunnels) and missing SRI without false positives on Stripe or SRI-pinned scripts", async () => {
  const originalFetch = global.fetch;
  const fakeLookup = async () => [{ address: "93.184.216.34", family: 4 }];
  const validSri = `sha384-${"A".repeat(64)}`;

  global.fetch = async (input) => {
    const url = String(input);
    if (url === "https://example.com/") {
      return new Response(
        [
          "<!doctype html><html><head>",
          '<script src="https://cdn.polyfill.io/v2/polyfill.min.js"></script>',
          '<script src="https://unpkg.com/htmx.org@latest"></script>',
          `<script src="https://cdn.jsdelivr.net/npm/alpinejs@3.14.0/dist/cdn.min.js" integrity="${validSri}" crossorigin="anonymous"></script>`,
          '<script src="https://js.stripe.com/v3/"></script>',
          "</head><body>ok</body></html>",
        ].join(""),
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    return new Response(null, { status: 404 });
  };

  try {
    const res = await runChecks("example.com", { lookup: fakeLookup });
    const polyfill = res.findings.find((f) => f.check_key === "compromised_script_source");
    assert.ok(polyfill, "should detect polyfill.io supply-chain IoC");
    assert.equal(polyfill.severity, "critical");

    const sriFindings = res.findings.filter((f) => f.check_key === "third_party_script_no_sri");
    assert.equal(sriFindings.length, 1, "only unpkg @latest should be flagged; Stripe and SRI-pinned jsdelivr must pass");
    assert.equal(sriFindings[0].severity, "medium");

    const markupOut = scanMarkupScriptSupplyChain(
      '<script src="https://test123.ngrok-free.app/dev.js"></script>',
      "index.html",
      CTX,
    );
    assert.equal(markupOut.length, 1);
    assert.equal(markupOut[0].check_key, "compromised_script_source");
  } finally {
    global.fetch = originalFetch;
  }
});

test("Certificate Transparency subdomain discovery filters monitored domains and ranks shadow staging hosts first", async () => {
  const fakeLookup = async () => [{ address: "93.184.216.34", family: 4 }];
  const fakeFetch = async (input) => {
    const url = String(input);
    if (url.startsWith("https://crt.sh/")) {
      return new Response(
        JSON.stringify([
          { name_value: "*.example.com\nstaging.example.com\ndead.example.com" },
          { name_value: "app.example.com\ndocs.example.com" },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const parsed = new URL(url);
      const name = parsed.searchParams.get("name");
      const type = parsed.searchParams.get("type");
      if (name === "staging.example.com" && type === "CNAME") {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 5, data: "cname.vercel-dns.com." }] }),
          { status: 200 },
        );
      }
      if (name === "docs.example.com" && type === "A") {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ Status: 3, Answer: [] }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const out = await discoverShadowSubdomains("example.com", {
    existingDomains: ["app.example.com"],
    fetchImpl: fakeFetch,
    lookup: fakeLookup,
  });

  assert.equal(out.ctQueried, true);
  assert.deepEqual(
    out.subdomains.map((s) => s.hostname),
    ["staging.example.com", "docs.example.com"],
  );
  assert.equal(out.subdomains[0].riskyEnvironment, true);
  assert.equal(out.subdomains[0].cnameTarget, "cname.vercel-dns.com");
});

test("POST /api/sites/discover-subdomains refuses unverified sites", async () => {
  const db = createFakeDb({
    tables: {
      sites: [{ id: SITE_ID, user_id: "user-a", domain: "example.com", status: "pending" }],
    },
  });
  const app = createApp({ db, serveStatic: false, logger: { log() {}, error() {} } });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/api/sites/discover-subdomains`, {
      method: "POST",
      headers: { authorization: "Bearer token-a", "content-type": "application/json" },
      body: JSON.stringify({ siteId: SITE_ID }),
    });
    assert.equal(res.status, 409);
  });
});

test("1-minute containment playbooks provide direct rotation consoles and track exposure duration", () => {
  const stripePlaybook = getContainmentPlaybook({
    check_key: "history_secret_stripe",
    severity: "critical",
    status: "open",
  });
  assert.ok(stripePlaybook);
  assert.equal(stripePlaybook.revokeUrl, "https://dashboard.stripe.com/apikeys");

  assert.equal(
    getContainmentPlaybook({ check_key: "header_referrer", severity: "low", status: "open" }),
    null,
  );

  const label = exposureWindowLabel(
    {
      first_seen_at: "2026-12-01T00:00:00.000Z",
      last_seen_at: "2026-12-01T02:30:00.000Z",
      status: "open",
    },
    Date.parse("2026-12-01T02:30:00.000Z"),
  );
  assert.equal(label, "Open for 2h 30m");
});

test("OWASP compliance matrix and posture grading stay honest on unscanned layers and correlate 3-layer assets", () => {
  const emptyGrade = computePostureGrade({ sites: [], connections: [], findings: [], scans: [] });
  assert.equal(emptyGrade.grade, "—");
  assert.equal(emptyGrade.score, null);

  const sites = [
    {
      id: SITE_ID,
      user_id: "user-a",
      domain: "vibeapp.vercel.app",
      status: "verified",
      last_scan_at: "2026-12-01T01:00:00.000Z",
    },
  ];
  const connections = [
    {
      id: "conn-sb",
      type: "supabase",
      projectRef: "projref12345",
      projectName: "Vibe DB",
      lastScanStatus: "completed",
      lastCheckedAt: "2026-12-01T01:00:00.000Z",
    },
  ];
  const findings = [
    {
      id: "f1",
      site_id: SITE_ID,
      check_key: "site_supabase_anon_exposure",
      affected_resource: "supabase:projref12345:users",
      severity: "critical",
      status: "open",
    },
  ];
  const scans = [
    { id: "sc-web", site_id: SITE_ID, status: "completed" },
    { id: "sc-gh", platform: "github", resource: "octo/vibeapp", status: "completed" },
  ];

  const posture = computePostureGrade({ sites, connections, findings, scans });
  assert.notEqual(posture.grade, "A", "open ship-blocker must prevent an A grade");
  assert.equal(posture.shipBlockers, 1);

  const matrixWithoutGitHub = buildOwaspControlMatrix({
    sites,
    connections,
    findings: [],
    scans: [{ id: "sc-web", site_id: SITE_ID, status: "completed" }],
  });
  assert.equal(matrixWithoutGitHub.find((c) => c.id === "A06")?.status, "not_scanned");
  assert.equal(matrixWithoutGitHub.find((c) => c.id === "A10")?.status, "not_scanned");
  assert.equal(matrixWithoutGitHub.find((c) => c.id === "A01")?.status, "pass");

  const assets = buildCorrelatedAssetInventory({ sites, connections, findings, scans });
  const webAsset = assets.find((a) => a.kind === "website");
  assert.ok(webAsset.linkedTo.some((l) => l.includes("projref12345 (connected)")));
  assert.ok(webAsset.linkedTo.some((l) => l.includes("octo/vibeapp")));
});

// ---------------------------------------------------------------------------
// Multi-backend expansion (Firebase / Convex / PocketBase) & 3-layer correlation
// ---------------------------------------------------------------------------

test("refuses privileged admin credentials on Firebase and Convex connections", () => {
  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "my-vibe-fb",
        apiKey: '{"type":"service_account","private_key":"..."}',
      }),
    /read-only/i,
  );
  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "convex",
        projectRef: "happy-otter-123",
        apiKey: "prod:happy-otter-123|secret",
      }),
    /read-only/i,
  );
});

test("scans connected Firebase, Convex, and PocketBase backends end-to-end", async () => {
  const fakeLookup = async () => [{ address: "93.184.216.34", family: 4 }];

  const fbFetch = async (input) => {
    const url = String(input);
    if (url.includes("/documents/users?")) {
      return new Response(JSON.stringify({ documents: [{ name: "doc1" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url === "https://vibe-fb-99-default-rtdb.firebaseio.com/.json?shallow=true") {
      return new Response(JSON.stringify({ accounts: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("firebasestorage.googleapis.com/v0/b/vibe-fb-99.firebasestorage.app/o")) {
      return new Response(JSON.stringify({ items: [{ name: "avatar.png" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(null, { status: 403 });
  };

  const fbResult = await scanFirebaseProject(
    "vibe-fb-99",
    "https://vibe-fb-99.firebaseapp.com",
    "public-attacker-view",
    { fetchImpl: fbFetch, lookup: fakeLookup },
  );
  assert.equal(fbResult.status, "completed");
  const fbKeys = fbResult.findings.map((f) => f.check_key);
  assert.ok(fbKeys.includes("firebase_firestore_open_collection"));
  assert.ok(fbKeys.includes("firebase_rtdb_open_read"));
  assert.ok(fbKeys.includes("firebase_storage_public_bucket"));

  const convexFetch = async (input) => {
    const url = String(input);
    if (url === "https://happy-otter-123.convex.cloud/version") {
      return new Response("ok", { status: 200 });
    }
    if (url === "https://happy-otter-123.convex.site/") {
      return new Response("ok", {
        status: 200,
        headers: {
          "access-control-allow-origin": "https://bulwark-cors-probe.example",
          "access-control-allow-credentials": "true",
        },
      });
    }
    return new Response(null, { status: 404 });
  };
  const cvxResult = await scanConvexDeployment("happy-otter-123", {
    fetchImpl: convexFetch,
    lookup: fakeLookup,
  });
  assert.ok(cvxResult.findings.some((f) => f.check_key === "convex_http_cors_permissive"));

  const pbFetch = async (input) => {
    const url = String(input);
    if (url === "https://pb.example.com/api/health") {
      return new Response(JSON.stringify({ code: 200 }), { status: 200 });
    }
    if (url === "https://pb.example.com/api/collections/users/records?perPage=1&fields=id") {
      return new Response(JSON.stringify({ totalItems: 14, items: [{ id: "u1" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ code: 403 }), { status: 403 });
  };
  const pbResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: pbFetch,
    lookup: fakeLookup,
  });
  assert.equal(pbResult.status, "completed");
  assert.ok(pbResult.findings.some((f) => f.check_key === "pocketbase_public_collection"));
});

test("flags unauthenticated Convex mutations and Next.js Server Actions while passing authenticated ones", () => {
  const badConvex = `import { mutation } from "./_generated/server";\nexport const deleteOrder = mutation({ handler: async (ctx, args) => { await ctx.db.delete(args.id); } });`;
  const cvxFindings = scanVibeCodeFootguns(badConvex, "convex/orders.ts", CTX);
  assert.ok(cvxFindings.some((f) => f.check_key === "convex_unauthenticated_mutation"));

  const safeConvex = `import { mutation } from "./_generated/server";\nexport const deleteOrder = mutation({ handler: async (ctx, args) => { const user = await ctx.auth.getUserIdentity(); if (!user) throw new Error("unauth"); await ctx.db.delete(args.id); } });`;
  assert.equal(scanVibeCodeFootguns(safeConvex, "convex/orders.ts", CTX).length, 0);

  const badAction = `"use server";\nexport async function removeAccount(id: string) {\n  await prisma.user.delete({ where: { id } });\n}`;
  const saFindings = scanVibeCodeFootguns(badAction, "app/actions/account.ts", CTX);
  assert.ok(saFindings.some((f) => f.check_key === "server_action_unauthenticated_mutation"));
});

test("correlates findings across Website, GitHub, and Backend into one stack-wide AI fix prompt", () => {
  const sites = [{ id: SITE_ID, domain: "vibeapp.com", status: "verified" }];
  const ghFinding = {
    id: "f-gh",
    site_id: null,
    platform: "github",
    resource: "octo/vibeapp",
    check_key: "supabase_migration_missing_rls",
    affected_resource: "migration_table:orders",
    title: "Migration creates table without RLS: orders",
    severity: "high",
    status: "open",
  };
  const sbFinding = {
    id: "f-sb",
    site_id: null,
    platform: "supabase",
    resource: "proj1234567890",
    check_key: "supabase_anon_readable_table",
    affected_resource: "anon_table:orders",
    title: "Unauthenticated anon key can read 18 rows in `orders`",
    severity: "critical",
    status: "open",
  };
  const webFinding = {
    id: "f-web",
    site_id: SITE_ID,
    platform: null,
    check_key: "site_supabase_anon_exposure",
    affected_resource: "supabase:proj1234567890:orders",
    title: "Live Supabase table `orders` exposes 18 rows to visitors",
    severity: "critical",
    status: "open",
  };

  const linked = findCorrelatedFindings(webFinding, [ghFinding, sbFinding, webFinding], sites, []);
  assert.equal(linked.length, 2, "website finding should link to both GitHub migration and Supabase backend findings");

  const prompt = buildFixPrompt(webFinding, "vibeapp.com", "nextjs-vercel", linked);
  assert.match(prompt, /Connected findings across your stack/);
  assert.match(prompt, /GitHub Repo · octo\/vibeapp/);
  assert.match(prompt, /Supabase Backend · proj1234567890/);

  const hintsBefore = detectUnconnectedBackends([webFinding], sites, []);
  assert.equal(hintsBefore.length, 1);
  assert.equal(hintsBefore[0].projectRef, "proj1234567890");

  const hintsAfter = detectUnconnectedBackends([webFinding], sites, [
    { id: "c1", type: "supabase", backendProvider: "supabase", projectRef: "proj1234567890" },
  ]);
  assert.equal(hintsAfter.length, 0);
});

test("per-website repo and database bindings link each site to its own repo and base and isolate unrelated apps", () => {
  assert.equal(normalizeRepoFullName("https://github.com/Astraa14/bulwark.git"), "Astraa14/bulwark");
  assert.deepEqual(parseSiteBindings({ display_name: "Plain Label" }), { v: 1 });
  assert.equal(serializeSiteBindings({ githubRepo: null, backendConnectionId: null }), null);

  const encodedA = serializeSiteBindings({
    githubConnectionId: "gh-1",
    githubRepo: "acme/shop-web",
    backendConnectionId: "db-a",
  });
  const encodedB = serializeSiteBindings({
    githubConnectionId: "gh-1",
    githubRepo: "acme/blog-cms",
    backendConnectionId: "db-b",
  });

  const siteA = { id: "site-a", domain: "getshop.io", status: "verified", display_name: encodedA };
  const siteB = { id: "site-b", domain: "readblog.io", status: "verified", display_name: encodedB };
  const connections = [
    { id: "gh-1", type: "github", githubUsername: "acme" },
    { id: "db-a", type: "supabase", backendProvider: "firebase", projectRef: "shop-fb-prod" },
    { id: "db-b", type: "supabase", backendProvider: "convex", projectRef: "blog-cvx-99" },
  ];

  const resolvedA = resolveSiteLinkedAssets(siteA, connections);
  assert.equal(resolvedA.githubRepo, "acme/shop-web");
  assert.equal(resolvedA.backendLabel, "Firebase: shop-fb-prod");

  const repoFindingA = {
    id: "f-repo-a",
    site_id: null,
    platform: "github",
    resource: "acme/shop-web",
    check_key: "firestore_open_rules",
    severity: "critical",
    status: "open",
  };
  const dbFindingA = {
    id: "f-db-a",
    site_id: null,
    platform: "supabase",
    connection_id: "db-a",
    resource: "firebase:shop-fb-prod",
    check_key: "firebase_firestore_open_collection",
    severity: "critical",
    status: "open",
  };
  const dbFindingB = {
    id: "f-db-b",
    site_id: null,
    platform: "supabase",
    connection_id: "db-b",
    resource: "convex:blog-cvx-99",
    check_key: "firebase_firestore_open_collection",
    severity: "critical",
    status: "open",
  };

  assert.equal(findingBelongsToSite(repoFindingA, siteA, connections), true);
  assert.equal(findingBelongsToSite(repoFindingA, siteB, connections), false);
  assert.equal(findingBelongsToSite(dbFindingA, siteA, connections), true);
  assert.equal(findingBelongsToSite(dbFindingA, siteB, connections), false);

  assert.equal(siteHealth(siteA, [repoFindingA], connections).label, "At risk");
  assert.equal(siteHealth(siteB, [repoFindingA], connections).label, "Healthy");

  // Correlation links Site A's repo finding to Site A's Firebase finding, NOT Site B's unrelated backend!
  const correlated = findCorrelatedFindings(
    repoFindingA,
    [repoFindingA, dbFindingA, dbFindingB],
    [siteA, siteB],
    connections,
  );
  assert.equal(correlated.length, 1);
  assert.equal(correlated[0].finding.id, "f-db-a");
  assert.match(correlated[0].relationship, /getshop\.io/);

  // Asset inventory explicitly connects getshop.io <-> acme/shop-web & Firebase: shop-fb-prod
  // even though getshop.io and shop-web do not share a slug.
  const inventory = buildCorrelatedAssetInventory({
    sites: [siteA, siteB],
    connections,
    findings: [repoFindingA, dbFindingA],
    scans: [],
  });
  const shopAsset = inventory.find((a) => a.key === "site:site-a");
  assert.ok(shopAsset.linkedTo.includes("GitHub: acme/shop-web"));
  assert.ok(shopAsset.linkedTo.includes("Firebase: shop-fb-prod (connected)"));
  assert.equal(shopAsset.openFindings, 2);
});
