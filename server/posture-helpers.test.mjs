import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCorrelatedAssetInventory,
  buildOwaspControlMatrix,
  computePostureGrade,
} from "../src/lib/compliance.ts";
import { exposureWindowLabel, getContainmentPlaybook } from "../src/lib/containmentPlaybook.ts";
import { detectUnconnectedBackends, findCorrelatedFindings } from "../src/lib/correlation.ts";
import {
  findingBelongsToSite,
  formatBackendBadge,
  formatBackendProviderName,
  normalizeRepoFullName,
  parseSiteBindings,
  resolveSiteLinkedAssets,
  serializeSiteBindings,
} from "../src/lib/siteBindings.ts";

function makeSite(overrides = {}) {
  return {
    id: "site-1",
    user_id: "user-1",
    domain: "acme.example.com",
    display_name: null,
    status: "verified",
    verify_token: "tok-1",
    scan_interval_minutes: 60,
    autonomy: "suggest",
    stack: "nextjs-vercel",
    last_scan_at: "2026-12-20T00:00:00.000Z",
    next_scan_at: "2026-12-20T01:00:00.000Z",
    created_at: "2026-12-01T00:00:00.000Z",
    ...overrides,
  };
}

function makeConnection(overrides = {}) {
  return {
    id: "conn-1",
    type: "supabase",
    backendProvider: "supabase",
    label: "Primary DB",
    preview: "abc***",
    lastCheckedAt: "2026-12-20T00:00:00.000Z",
    createdAt: "2026-12-01T00:00:00.000Z",
    lastScanStatus: "completed",
    projectRef: "abcdefghijklmnop",
    projectName: "Acme Prod",
    ...overrides,
  };
}

function makeFinding(overrides = {}) {
  return {
    id: "f-1",
    site_id: "site-1",
    scan_id: "scan-1",
    check_key: "header_csp",
    title: "Missing Content-Security-Policy",
    severity: "medium",
    status: "open",
    detail: null,
    evidence: null,
    url: "https://acme.example.com/",
    platform: null,
    connection_id: null,
    resource: null,
    affected_resource: null,
    explanation: null,
    explanation_model: null,
    explained_at: null,
    first_seen_at: "2026-12-20T00:00:00.000Z",
    last_seen_at: "2026-12-20T00:00:00.000Z",
    ...overrides,
  };
}

function makeScan(overrides = {}) {
  return {
    id: "scan-1",
    site_id: "site-1",
    platform: null,
    resource: null,
    started_at: "2026-12-20T00:00:00.000Z",
    finished_at: "2026-12-20T00:01:00.000Z",
    status: "completed",
    http_status: 200,
    response_ms: 150,
    checks_total: 10,
    checks_passed: 10,
    error: null,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// siteBindings.ts
// ---------------------------------------------------------------------------

test("normalizeRepoFullName strips GitHub URLs, .git suffixes, and rejects invalid slugs", () => {
  assert.equal(
    normalizeRepoFullName("  https://github.com/Astraa14/bulwark.git "),
    "Astraa14/bulwark",
  );
  assert.equal(
    normalizeRepoFullName("http://github.com/octocat/hello-world"),
    "octocat/hello-world",
  );
  assert.equal(normalizeRepoFullName("/owner/repo.name/"), "owner/repo.name");
  assert.equal(normalizeRepoFullName("https://github.com/owner/repo.git/"), "owner/repo.git");
  assert.equal(normalizeRepoFullName("not-a-repo"), null);
  assert.equal(normalizeRepoFullName("a/b/c"), null);
  assert.equal(normalizeRepoFullName("   "), null);
  assert.equal(normalizeRepoFullName(null), null);
});

test("parseSiteBindings and serializeSiteBindings handle plain names, malformed JSON, and valid bindings", () => {
  assert.deepEqual(parseSiteBindings(null), { v: 1 });
  assert.deepEqual(parseSiteBindings({ display_name: "Marketing Site" }), { v: 1 });
  assert.deepEqual(parseSiteBindings({ display_name: "{not-json" }), { v: 1 });
  assert.deepEqual(
    parseSiteBindings({ display_name: JSON.stringify({ v: 2, githubRepo: "a/b" }) }),
    {
      v: 1,
    },
  );

  // githubConnectionId is cleared when githubRepo is invalid or missing.
  const withoutRepo = parseSiteBindings({
    display_name: JSON.stringify({
      v: 1,
      githubRepo: "invalid",
      githubConnectionId: "gh-1",
      backendConnectionId: "  sb-1 ",
    }),
  });
  assert.deepEqual(withoutRepo, {
    v: 1,
    githubConnectionId: null,
    githubRepo: null,
    backendConnectionId: "sb-1",
  });

  assert.equal(serializeSiteBindings({ githubRepo: "bad", githubConnectionId: "gh-1" }), null);

  const encoded = serializeSiteBindings({
    githubRepo: "https://github.com/Astraa14/bulwark.git",
    githubConnectionId: " gh-1 ",
    backendConnectionId: " sb-1 ",
  });
  assert.ok(encoded);
  assert.deepEqual(parseSiteBindings({ display_name: encoded }), {
    v: 1,
    githubConnectionId: "gh-1",
    githubRepo: "Astraa14/bulwark",
    backendConnectionId: "sb-1",
  });
});

test("formatBackendProviderName, formatBackendBadge, and resolveSiteLinkedAssets resolve bindings accurately", () => {
  assert.equal(formatBackendProviderName("firebase"), "Firebase");
  assert.equal(formatBackendProviderName("convex"), "Convex");
  assert.equal(formatBackendProviderName("pocketbase"), "PocketBase");
  assert.equal(formatBackendProviderName(null), "Supabase");

  const fbConn = makeConnection({
    id: "fb-1",
    backendProvider: "firebase",
    projectName: null,
    projectRef: "my-fb-app",
    label: "Fallback",
  });
  assert.equal(formatBackendBadge(fbConn), "Firebase: my-fb-app");
  assert.equal(
    formatBackendBadge(
      makeConnection({
        backendProvider: "convex",
        projectName: null,
        projectRef: null,
        label: null,
      }),
    ),
    "Convex",
  );

  const ghConn1 = makeConnection({ id: "gh-1", type: "github", backendProvider: undefined });
  const ghConn2 = makeConnection({ id: "gh-2", type: "github", backendProvider: undefined });
  const site = makeSite({
    display_name: serializeSiteBindings({
      githubRepo: "Astraa14/bulwark",
      githubConnectionId: "missing-id",
      backendConnectionId: "fb-1",
    }),
  });

  const resolved = resolveSiteLinkedAssets(site, [ghConn1, ghConn2, fbConn]);
  assert.equal(resolved.githubRepo, "Astraa14/bulwark");
  assert.equal(resolved.githubConnection?.id, "gh-1");
  assert.equal(resolved.backendConnection?.id, "fb-1");
  assert.equal(resolved.backendLabel, "Firebase: my-fb-app");

  const unboundSite = makeSite({ display_name: null });
  const unbound = resolveSiteLinkedAssets(unboundSite, [ghConn1, fbConn]);
  assert.equal(unbound.githubConnection, null);
  assert.equal(unbound.backendConnection, null);
  assert.equal(unbound.backendLabel, null);
});

test("findingBelongsToSite matches direct site_id, bound GitHub repo, and bound backend connection", () => {
  const fbConn = makeConnection({
    id: "fb-1",
    type: "supabase",
    backendProvider: "firebase",
    projectRef: "proj-123",
  });
  const site = makeSite({
    id: "site-1",
    display_name: serializeSiteBindings({
      githubRepo: "Astraa14/bulwark",
      backendConnectionId: "fb-1",
    }),
  });

  assert.equal(findingBelongsToSite(makeFinding({ site_id: "site-1" }), site, [fbConn]), true);
  assert.equal(
    findingBelongsToSite(
      makeFinding({ site_id: null, platform: "github", resource: "astraa14/BULWARK" }),
      site,
      [fbConn],
    ),
    true,
  );
  assert.equal(
    findingBelongsToSite(
      makeFinding({
        site_id: null,
        platform: "supabase",
        connection_id: "fb-1",
        resource: "other",
      }),
      site,
      [fbConn],
    ),
    true,
  );
  assert.equal(
    findingBelongsToSite(
      makeFinding({
        site_id: null,
        platform: "supabase",
        connection_id: null,
        resource: "firebase:proj-123",
      }),
      site,
      [fbConn],
    ),
    true,
  );
  assert.equal(
    findingBelongsToSite(
      makeFinding({ site_id: "site-2", platform: "github", resource: "other/repo" }),
      site,
      [fbConn],
    ),
    false,
  );
});

// ---------------------------------------------------------------------------
// compliance.ts — computePostureGrade
// ---------------------------------------------------------------------------

test("computePostureGrade returns pending grade before any completed scan", () => {
  const grade = computePostureGrade({
    sites: [makeSite({ last_scan_at: null })],
    connections: [makeConnection({ lastScanStatus: "running" })],
    findings: [makeFinding({ status: "resolved" })],
    scans: [makeScan({ status: "failed" })],
  });
  assert.equal(grade.grade, "—");
  assert.equal(grade.score, null);
  assert.equal(grade.resolvedCount, 1);
  assert.equal(grade.openFindings, 0);
});

test("computePostureGrade assigns A through F grades and enforces ship-blocker ceiling", () => {
  const scannedSite = makeSite();

  // Grade A: 1 medium non-blocker => penalty 7 => score 93, ignores info and resolved findings.
  const gradeA = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: [
      makeFinding({ id: "m1", check_key: "header_csp", severity: "medium" }),
      makeFinding({ id: "i1", check_key: "server_banner", severity: "info" }),
      makeFinding({ id: "r1", check_key: "exposed_git", severity: "critical", status: "resolved" }),
    ],
    scans: [],
  });
  assert.equal(gradeA.grade, "A");
  assert.equal(gradeA.score, 93);
  assert.equal(gradeA.shipBlockers, 0);
  assert.equal(gradeA.resolvedCount, 1);

  // Ship-blocker cap: single medium ship-blocker forces penalty >= 18 (score 82) and caps at C.
  const blockerCapped = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: [
      makeFinding({
        id: "b1",
        check_key: "stripe_test_key_in_production",
        severity: "medium",
      }),
    ],
    scans: [],
  });
  assert.equal(blockerCapped.score, 82);
  assert.equal(blockerCapped.grade, "C");
  assert.equal(blockerCapped.tone, "high");
  assert.equal(blockerCapped.shipBlockers, 1);
  assert.match(blockerCapped.label, /Ship-blocker/);

  // Grade B: 2 medium non-blockers => penalty 14 => score 86.
  const gradeB = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: [
      makeFinding({ id: "m1", severity: "medium" }),
      makeFinding({ id: "m2", severity: "medium" }),
    ],
    scans: [],
  });
  assert.equal(gradeB.grade, "B");
  assert.equal(gradeB.score, 86);

  // Grade C without blockers: 4 medium => penalty 28 => score 72.
  const gradeC = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: Array.from({ length: 4 }, (_, i) =>
      makeFinding({ id: `m-${i}`, severity: "medium" }),
    ),
    scans: [],
  });
  assert.equal(gradeC.grade, "C");
  assert.equal(gradeC.score, 72);
  assert.equal(gradeC.tone, "medium");

  // Grade D: 2 critical => penalty 56 => score 44.
  const gradeD = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: [
      makeFinding({ id: "c1", severity: "critical" }),
      makeFinding({ id: "c2", severity: "critical" }),
    ],
    scans: [],
  });
  assert.equal(gradeD.grade, "D");
  assert.equal(gradeD.score, 44);

  // Grade F: 4 critical => penalty 112 => clamped to 0.
  const gradeF = computePostureGrade({
    sites: [scannedSite],
    connections: [],
    findings: Array.from({ length: 4 }, (_, i) =>
      makeFinding({ id: `c-${i}`, severity: "critical" }),
    ),
    scans: [],
  });
  assert.equal(gradeF.grade, "F");
  assert.equal(gradeF.score, 0);
  assert.equal(gradeF.tone, "critical");
});

// ---------------------------------------------------------------------------
// compliance.ts — buildOwaspControlMatrix & buildCorrelatedAssetInventory
// ---------------------------------------------------------------------------

test("buildOwaspControlMatrix tracks scan coverage and maps open findings across OWASP controls", () => {
  const unscanned = buildOwaspControlMatrix({
    sites: [makeSite({ last_scan_at: null })],
    connections: [],
    findings: [],
    scans: [],
  });
  assert.equal(unscanned.length, 8);
  assert.ok(unscanned.every((row) => row.status === "not_scanned"));

  // Website scan covers A01, A02, A03, A05, A07, A08 — but not A06 or A10.
  const webOnly = buildOwaspControlMatrix({
    sites: [makeSite()],
    connections: [],
    findings: [],
    scans: [],
  });
  const byId = (rows) => Object.fromEntries(rows.map((r) => [r.id, r]));
  const webMap = byId(webOnly);
  assert.equal(webMap.A01.status, "pass");
  assert.equal(webMap.A06.status, "not_scanned");
  assert.equal(webMap.A10.status, "not_scanned");

  // GitHub scan + findings spanning multiple OWASP categories (info & resolved ignored).
  const full = buildOwaspControlMatrix({
    sites: [makeSite()],
    connections: [makeConnection({ type: "github", lastScanStatus: "completed" })],
    findings: [
      makeFinding({ id: "1", check_key: "supabase_table_no_rls", severity: "critical" }),
      makeFinding({ id: "2", check_key: "secret_openai", severity: "critical" }),
      makeFinding({ id: "3", check_key: "sql_raw_interpolation", severity: "high" }),
      makeFinding({ id: "4", check_key: "exposed_git", severity: "high" }),
      makeFinding({ id: "5", check_key: "dep_vuln_lodash", severity: "high" }),
      makeFinding({ id: "6", check_key: "jwt_decode_without_verify", severity: "high" }),
      makeFinding({ id: "7", check_key: "workflow_unpinned_action", severity: "medium" }),
      makeFinding({ id: "8", check_key: "ssrf_unvalidated_fetch", severity: "high" }),
      makeFinding({ id: "9", check_key: "header_csp", severity: "info" }),
      makeFinding({ id: "10", check_key: "exposed_env", severity: "critical", status: "resolved" }),
    ],
    scans: [],
  });
  const fullMap = byId(full);
  for (const id of ["A01", "A02", "A03", "A05", "A06", "A07", "A08", "A10"]) {
    assert.equal(fullMap[id].status, "action_needed", `expected ${id} action_needed`);
    assert.equal(fullMap[id].openCount, 1, `expected ${id} openCount=1`);
  }
  assert.equal(fullMap.A01.blockerCount, 1);
  assert.equal(fullMap.A02.blockerCount, 1);
  assert.equal(fullMap.A08.blockerCount, 0);
});

test("buildCorrelatedAssetInventory links websites, GitHub repos, and backend projects across layers", () => {
  const sbConn = makeConnection({
    id: "sb-1",
    type: "supabase",
    backendProvider: "supabase",
    projectRef: "abcdefghijklmnop",
    projectName: "Acme DB",
  });
  const boundSite = makeSite({
    id: "site-bound",
    domain: "app.acme.io",
    display_name: serializeSiteBindings({
      githubRepo: "acme-org/web-app",
      backendConnectionId: "sb-1",
    }),
  });
  const slugSite = makeSite({
    id: "site-slug",
    domain: "billing.example.com",
    display_name: null,
  });

  const inventory = buildCorrelatedAssetInventory({
    sites: [boundSite, slugSite],
    connections: [sbConn],
    findings: [
      makeFinding({
        id: "f-site-sb",
        site_id: "site-bound",
        check_key: "site_supabase_anon_exposure",
        affected_resource: "supabase:abcdefghijklmnop:users",
      }),
      makeFinding({
        id: "f-site-extra-sb",
        site_id: "site-bound",
        check_key: "site_supabase_anon_exposure",
        affected_resource: "supabase:unconnectedref12:orders",
      }),
      makeFinding({
        id: "f-gh-1",
        site_id: null,
        platform: "github",
        resource: "acme-org/billing",
        check_key: "secret_stripe",
      }),
      makeFinding({
        id: "f-sb-1",
        site_id: null,
        platform: "supabase",
        connection_id: "sb-1",
        resource: "abcdefghijklmnop",
        check_key: "supabase_table_no_rls",
      }),
    ],
    scans: [
      makeScan({
        id: "scan-gh",
        site_id: null,
        platform: "github",
        resource: "acme-org/web-app",
        status: "completed",
      }),
    ],
  });

  const byKey = Object.fromEntries(inventory.map((a) => [a.key, a]));

  // Bound site links to explicit repo, connected Supabase (not duplicated), and discovered Supabase ref.
  assert.deepEqual(byKey["site:site-bound"].linkedTo, [
    "GitHub: acme-org/web-app",
    "Supabase: Acme DB (connected)",
    "Supabase: unconnectedref12",
  ]);
  assert.equal(byKey["site:site-bound"].openFindings, 3);

  // Unbound site links via >=4 char slug ("billing") to acme-org/billing.
  assert.deepEqual(byKey["site:site-slug"].linkedTo, ["GitHub: acme-org/billing"]);
  assert.deepEqual(byKey["github:acme-org/billing"].linkedTo, ["Website: billing.example.com"]);
  assert.equal(byKey["github:acme-org/billing"].openFindings, 1);

  assert.deepEqual(byKey["supabase:sb-1"].linkedTo, ["Website: app.acme.io"]);
  assert.equal(byKey["supabase:sb-1"].openFindings, 1);
});

// ---------------------------------------------------------------------------
// correlation.ts
// ---------------------------------------------------------------------------

test("findCorrelatedFindings links cross-layer findings, honors site isolation, and caps at 6", () => {
  const siteA = makeSite({
    id: "site-a",
    domain: "alpha.example.com",
    display_name: serializeSiteBindings({ githubRepo: "org/alpha" }),
  });
  const siteB = makeSite({
    id: "site-b",
    domain: "beta.example.com",
    display_name: serializeSiteBindings({ githubRepo: "org/beta" }),
  });
  const fbConn = makeConnection({
    id: "conn-fb",
    backendProvider: "firebase",
    projectRef: "alpha-fb",
  });
  const cvConn = makeConnection({
    id: "conn-cv",
    backendProvider: "convex",
    projectRef: "alpha-cv",
  });
  const pbConn = makeConnection({
    id: "conn-pb",
    backendProvider: "pocketbase",
    projectRef: "pb.alpha.com",
  });

  const ghMigration = makeFinding({
    id: "gh-mig",
    site_id: null,
    platform: "github",
    resource: "org/alpha",
    check_key: "supabase_migration_missing_rls",
    affected_resource: "migration_table:orders",
  });
  const liveTable = makeFinding({
    id: "web-table",
    site_id: "site-a",
    platform: null,
    check_key: "site_supabase_anon_exposure",
    affected_resource: "supabase:abcdefghijklmnop:orders",
  });
  const unrelatedSiteTable = makeFinding({
    id: "web-other-table",
    site_id: "site-b",
    platform: null,
    check_key: "site_supabase_anon_exposure",
    affected_resource: "supabase:zzzzzzzzzzzzzzzz:orders",
  });
  const sameLayerTable = makeFinding({
    id: "gh-same-layer",
    site_id: null,
    platform: "github",
    resource: "org/alpha",
    check_key: "supabase_migration_missing_rls",
    affected_resource: "migration_table:orders",
  });
  const resolvedSbTable = makeFinding({
    id: "sb-resolved",
    site_id: null,
    platform: "supabase",
    status: "resolved",
    affected_resource: "table:orders",
  });

  const tableMatches = findCorrelatedFindings(
    ghMigration,
    [ghMigration, liveTable, unrelatedSiteTable, sameLayerTable, resolvedSbTable],
    [siteA, siteB],
    [fbConn, cvConn, pbConn],
  );
  assert.equal(tableMatches.length, 1);
  assert.equal(tableMatches[0].finding.id, "web-table");
  assert.equal(tableMatches[0].layerLabel, "Live Website");
  assert.equal(tableMatches[0].targetLabel, "alpha.example.com");
  assert.equal(
    tableMatches[0].relationship,
    'Table/collection "orders" exposed across Live Website (alpha.example.com)',
  );

  // History vs live secret on GitHub correlates despite sharing platform="github".
  const ghLiveSecret = makeFinding({
    id: "sec-live",
    site_id: null,
    platform: "github",
    resource: "org/alpha",
    check_key: "secret_openai",
  });
  const ghHistSecret = makeFinding({
    id: "sec-hist",
    site_id: null,
    platform: "github",
    resource: "org/alpha",
    check_key: "history_secret_openai",
  });
  const webEnvSecret = makeFinding({
    id: "env-web",
    site_id: "site-a",
    platform: null,
    check_key: "client_exposed_secret_env",
  });
  const secretMatches = findCorrelatedFindings(
    ghLiveSecret,
    [ghLiveSecret, ghHistSecret, webEnvSecret],
    [siteA],
    [],
  );
  assert.equal(secretMatches.length, 2);
  assert.match(secretMatches[0].relationship, /Same openai credential family/);
  assert.match(
    secretMatches[1].relationship,
    /Client-exposed env variable paired with leaked bundle secret/,
  );

  // Backend provider labels & Convex mutation <-> HTTP CORS pairing.
  const cvMutation = makeFinding({
    id: "cv-mut",
    site_id: null,
    platform: "github",
    resource: "org/alpha",
    check_key: "convex_unauthenticated_mutation",
  });
  const cvCors = makeFinding({
    id: "cv-cors",
    site_id: null,
    platform: "supabase",
    connection_id: "conn-cv",
    resource: "convex:alpha-cv",
    check_key: "convex_http_cors_permissive",
  });
  const cvMatches = findCorrelatedFindings(cvMutation, [cvMutation, cvCors], [siteA], [cvConn]);
  assert.equal(cvMatches[0].layerLabel, "Convex Backend");
  assert.equal(cvMatches[0].targetLabel, "alpha-cv");
  assert.equal(cvMatches[0].relationship, "Convex code and live deployment exposure");

  // Cap at 6 correlated results.
  const fbRule = makeFinding({
    id: "fb-rule",
    site_id: null,
    platform: "github",
    check_key: "firestore_open_rules",
  });
  const manyLiveFb = Array.from({ length: 8 }, (_, idx) =>
    makeFinding({
      id: `fb-web-${idx}`,
      site_id: null,
      platform: null,
      check_key: "site_firebase_open_db",
    }),
  );
  assert.equal(findCorrelatedFindings(fbRule, [fbRule, ...manyLiveFb], [], []).length, 6);
});

test("detectUnconnectedBackends surfaces unique unconnected Supabase and Firebase refs from live sites", () => {
  const site = makeSite({ id: "site-1", domain: "live.example.com" });
  const connectedSb = makeConnection({
    id: "conn-sb",
    backendProvider: "supabase",
    projectRef: "alreadyconnected1",
  });

  const hints = detectUnconnectedBackends(
    [
      makeFinding({
        id: "1",
        site_id: "site-1",
        affected_resource: "supabase:alreadyconnected1:users",
      }),
      makeFinding({
        id: "2",
        site_id: "site-1",
        affected_resource: "supabase:NewProjectRef123:orders",
      }),
      makeFinding({
        id: "3",
        site_id: "site-1",
        affected_resource: "supabase:newprojectref123:profiles",
      }),
      makeFinding({
        id: "4",
        site_id: "site-1",
        affected_resource: "firebase:firestore:My-Firebase-1:posts",
      }),
      makeFinding({
        id: "5",
        site_id: null,
        affected_resource: "supabase:orphanproject123:items",
      }),
    ],
    [site],
    [connectedSb],
  );

  assert.deepEqual(hints, [
    { provider: "supabase", projectRef: "newprojectref123", fromDomain: "live.example.com" },
    { provider: "firebase", projectRef: "my-firebase-1", fromDomain: "live.example.com" },
  ]);
});

// ---------------------------------------------------------------------------
// containmentPlaybook.ts
// ---------------------------------------------------------------------------

test("exposureWindowLabel formats open durations, resolved spans, and invalid dates", () => {
  const baseMs = Date.parse("2026-12-20T00:00:00.000Z");

  assert.equal(exposureWindowLabel(makeFinding({ first_seen_at: "not-a-date" }), baseMs), "—");
  assert.equal(
    exposureWindowLabel(
      makeFinding({ status: "open", first_seen_at: "2026-12-20T00:00:00.000Z" }),
      baseMs + 20_000,
    ),
    "Open for < 1m",
  );
  assert.equal(
    exposureWindowLabel(
      makeFinding({ status: "open", first_seen_at: "2026-12-20T00:00:00.000Z" }),
      baseMs + 45 * 60_000,
    ),
    "Open for 45m",
  );
  assert.equal(
    exposureWindowLabel(
      makeFinding({ status: "open", first_seen_at: "2026-12-20T00:00:00.000Z" }),
      baseMs + 135 * 60_000,
    ),
    "Open for 2h 15m",
  );
  assert.equal(
    exposureWindowLabel(
      makeFinding({ status: "open", first_seen_at: "2026-12-20T00:00:00.000Z" }),
      baseMs + 72 * 3600_000,
    ),
    "Open for 3d",
  );
  assert.equal(
    exposureWindowLabel(
      makeFinding({
        status: "resolved",
        first_seen_at: "2026-12-20T00:00:00.000Z",
        last_seen_at: "2026-12-20T00:00:30.000Z",
      }),
    ),
    "Resolved after initial scan",
  );
  assert.equal(
    exposureWindowLabel(
      makeFinding({
        status: "resolved",
        first_seen_at: "2026-12-20T00:00:00.000Z",
        last_seen_at: "2026-12-20T03:00:00.000Z",
      }),
    ),
    "Active for 3h before resolution",
  );
});

test("getContainmentPlaybook returns urgent runbooks for high-blast-radius findings and null otherwise", () => {
  assert.equal(getContainmentPlaybook(makeFinding({ check_key: "header_csp" })), null);

  const secretBook = getContainmentPlaybook(makeFinding({ check_key: "history_secret_openai" }));
  assert.ok(secretBook);
  assert.equal(secretBook.urgencyLabel, "Credential compromise");
  assert.equal(secretBook.revokeUrl, "https://platform.openai.com/api-keys");
  assert.match(secretBook.steps[2], /historical finding/i);

  const genericEnvBook = getContainmentPlaybook(makeFinding({ check_key: "exposed_env" }));
  assert.ok(genericEnvBook);
  assert.equal(genericEnvBook.revokeUrl, null);
  assert.match(genericEnvBook.steps[2], /Re-check now/);

  const sbTableBook = getContainmentPlaybook(
    makeFinding({
      check_key: "supabase_anon_readable_table",
      url: "https://supabase.com/dashboard/project/abc/editor",
    }),
  );
  assert.equal(sbTableBook?.revokeUrl, "https://supabase.com/dashboard/project/abc/editor");

  const sbBucketBook = getContainmentPlaybook(
    makeFinding({ check_key: "supabase_public_storage", url: "https://evil.example.com" }),
  );
  assert.equal(sbBucketBook?.revokeUrl, "https://supabase.com/dashboard");

  const fbBook = getContainmentPlaybook(
    makeFinding({ check_key: "firebase_rtdb_open_read", url: null }),
  );
  assert.equal(fbBook?.revokeUrl, "https://console.firebase.google.com/");

  const pbBook = getContainmentPlaybook(
    makeFinding({ check_key: "pocketbase_public_collection", url: "https://pb.acme.io/_/" }),
  );
  assert.equal(pbBook?.revokeUrl, "https://pb.acme.io/_/");

  assert.equal(
    getContainmentPlaybook(makeFinding({ check_key: "dns_dangling_cname" }))?.urgencyLabel,
    "Subdomain hijack risk",
  );
  assert.equal(
    getContainmentPlaybook(makeFinding({ check_key: "compromised_script_source" }))?.urgencyLabel,
    "Supply-chain IoC",
  );
  assert.equal(
    getContainmentPlaybook(makeFinding({ check_key: "ai_route_without_auth" }))?.urgencyLabel,
    "Wallet-drain exposure",
  );
});
