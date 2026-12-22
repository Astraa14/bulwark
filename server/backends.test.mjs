import test from "node:test";
import assert from "node:assert/strict";
import {
  PUBLIC_PROBE_SENTINEL,
  normalizeBackendConnectionInput,
  parseBackendRef,
  scanConvexDeployment,
  scanFirebaseProject,
  scanPocketBaseProject,
} from "./backends.mjs";

const PUBLIC_LOOKUP = async () => [{ address: "93.184.216.34", family: 4 }];
const PRIVATE_LOOKUP = async () => [{ address: "10.0.0.5", family: 4 }];

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

// ---------------------------------------------------------------------------
// parseBackendRef
// ---------------------------------------------------------------------------

test("parseBackendRef recognizes prefixed providers and defaults unprefixed refs to supabase", () => {
  assert.deepEqual(parseBackendRef("firebase:my-app-123"), {
    provider: "firebase",
    target: "my-app-123",
  });
  assert.deepEqual(parseBackendRef("  CONVEX:happy-otter-123 "), {
    provider: "convex",
    target: "happy-otter-123",
  });
  assert.deepEqual(parseBackendRef("PocketBase:pb.example.com"), {
    provider: "pocketbase",
    target: "pb.example.com",
  });
  assert.deepEqual(parseBackendRef("abcdefghijklmnop"), {
    provider: "supabase",
    target: "abcdefghijklmnop",
  });
  assert.deepEqual(parseBackendRef("other:something"), {
    provider: "supabase",
    target: "other:something",
  });
  assert.deepEqual(parseBackendRef(null), {
    provider: "supabase",
    target: "",
  });
});

// ---------------------------------------------------------------------------
// normalizeBackendConnectionInput — Firebase, Convex, PocketBase validation
// ---------------------------------------------------------------------------

test("normalizeBackendConnectionInput normalizes valid Firebase inputs and optional RTDB URL", () => {
  const basic = normalizeBackendConnectionInput({
    backendProvider: "firebase",
    projectRef: "  My-App-123.firebaseapp.com ",
  });
  assert.deepEqual(basic, {
    backendProvider: "firebase",
    projectRef: "firebase:my-app-123",
    projectUrl: "https://my-app-123.firebaseapp.com",
    apiKey: PUBLIC_PROBE_SENTINEL,
  });

  const withKeyAndRtdb = normalizeBackendConnectionInput({
    backendProvider: "firebase",
    projectId: "my-app-123",
    projectUrl: "https://my-app-123-default-rtdb.Asia-Southeast1.firebasedatabase.app/path",
    apiKey: "AIzaSyD1234567890abcdefghij",
  });
  assert.deepEqual(withKeyAndRtdb, {
    backendProvider: "firebase",
    projectRef: "firebase:my-app-123",
    projectUrl: "https://my-app-123-default-rtdb.asia-southeast1.firebasedatabase.app",
    apiKey: "AIzaSyD1234567890abcdefghij",
  });

  const withSentinel = normalizeBackendConnectionInput({
    backendProvider: "firebase",
    projectRef: "my-app-123",
    apiKey: PUBLIC_PROBE_SENTINEL,
  });
  assert.equal(withSentinel.apiKey, PUBLIC_PROBE_SENTINEL);
});

test("normalizeBackendConnectionInput rejects Firebase service_account keys and invalid fields", () => {
  const saPayloads = [
    '{"type": "service_account", "project_id": "my-app-123"}',
    '{"private_key": "-----BEGIN PRIVATE KEY-----"}',
    '{"client_email": "firebase-adminsdk@my-app-123.iam.gserviceaccount.com"}',
  ];
  for (const apiKey of saPayloads) {
    assert.throws(
      () =>
        normalizeBackendConnectionInput({
          backendProvider: "firebase",
          projectRef: "my-app-123",
          apiKey,
        }),
      /service-account|read-only/i,
    );
  }

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "bad",
      }),
    /valid Firebase project ID/i,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "-leading-hyphen",
      }),
    /valid Firebase project ID/i,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "my-app-123",
        apiKey: "not-a-valid-web-key",
      }),
    /AIza/,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "my-app-123",
        projectUrl: "not a url",
      }),
    /Invalid Firebase Realtime Database URL/i,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "my-app-123",
        projectUrl: "http://my-app-123.firebaseio.com",
      }),
    /https:\/\/\*\.firebaseio\.com/i,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "firebase",
        projectRef: "my-app-123",
        projectUrl: "https://evil.example.com",
      }),
    /firebaseio\.com/i,
  );
});

test("normalizeBackendConnectionInput normalizes Convex slugs and rejects deploy keys", () => {
  const fromUrl = normalizeBackendConnectionInput({
    backendProvider: "convex",
    projectRef: "https://Happy-Otter-123.convex.cloud/api",
  });
  assert.deepEqual(fromUrl, {
    backendProvider: "convex",
    projectRef: "convex:happy-otter-123",
    projectUrl: "https://happy-otter-123.convex.cloud",
    apiKey: PUBLIC_PROBE_SENTINEL,
  });

  const fromSite = normalizeBackendConnectionInput({
    backendProvider: "convex",
    deploymentSlug: "happy-otter-123.convex.site",
  });
  assert.equal(fromSite.projectRef, "convex:happy-otter-123");

  for (const deployKey of [
    "prod:happy-otter-123|secret",
    "dev:happy-otter-123|secret",
    "PREVIEW:happy-otter-123|secret",
  ]) {
    assert.throws(
      () =>
        normalizeBackendConnectionInput({
          backendProvider: "convex",
          projectRef: "happy-otter-123",
          apiKey: deployKey,
        }),
      /deploy key|read-only/i,
    );
  }

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "convex",
        projectRef: "ab",
      }),
    /Convex deployment slug/i,
  );
});

test("normalizeBackendConnectionInput validates PocketBase URLs and blocks private/local hosts", () => {
  const bareHost = normalizeBackendConnectionInput({
    backendProvider: "pocketbase",
    projectRef: "PB.Example.com/admin",
  });
  assert.deepEqual(bareHost, {
    backendProvider: "pocketbase",
    projectRef: "pocketbase:pb.example.com",
    projectUrl: "https://pb.example.com",
    apiKey: PUBLIC_PROBE_SENTINEL,
  });

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "pocketbase",
        projectUrl: "http://pb.example.com",
      }),
    /https:\/\//i,
  );

  assert.throws(
    () =>
      normalizeBackendConnectionInput({
        backendProvider: "pocketbase",
        projectUrl: "https://user:pass@pb.example.com",
      }),
    /embedded credentials/i,
  );

  for (const localTarget of [
    "https://localhost:8090",
    "https://pocketbase.local",
    "https://127.0.0.1",
    "https://10.0.0.5",
    "https://192.168.1.10",
    "https://169.254.169.254",
    "https://0.0.0.0",
  ]) {
    assert.throws(
      () =>
        normalizeBackendConnectionInput({
          backendProvider: "pocketbase",
          projectUrl: localTarget,
        }),
      /publicly reachable/i,
    );
  }
});

test("normalizeBackendConnectionInput rejects unsupported providers", () => {
  assert.throws(
    () => normalizeBackendConnectionInput({ backendProvider: "dynamo", projectRef: "tbl" }),
    /Unsupported backend provider/i,
  );
});

// ---------------------------------------------------------------------------
// scanFirebaseProject — probe outcomes
// ---------------------------------------------------------------------------

test("scanFirebaseProject rejects invalid project ID without network calls", async () => {
  let called = false;
  const result = await scanFirebaseProject("bad", "", "", {
    fetchImpl: async () => {
      called = true;
      return new Response(null, { status: 200 });
    },
    lookup: PUBLIC_LOOKUP,
  });

  assert.equal(called, false);
  assert.equal(result.status, "failed");
  assert.equal(result.checksTotal, 1);
  assert.equal(result.checksErrored, 1);
  assert.equal(result.checkResults[0].key, "firebase_access");
  assert.equal(result.checkResults[0].status, "error");
});

test("scanFirebaseProject passes when all unauthenticated probes are denied", async () => {
  const result = await scanFirebaseProject(
    "firebase:secure-app-01",
    "https://secure-app-01.firebaseapp.com",
    PUBLIC_PROBE_SENTINEL,
    {
      fetchImpl: async () => new Response(JSON.stringify({ error: "Permission denied" }), { status: 403 }),
      lookup: PUBLIC_LOOKUP,
    },
  );

  assert.equal(result.status, "completed");
  assert.equal(result.error, null);
  assert.equal(result.findings.length, 0);
  assert.equal(result.checksTotal, 3);
  assert.equal(result.checksPassed, 3);
  assert.equal(result.checksErrored, 0);
  assert.deepEqual(
    result.checkResults.map((c) => [c.key, c.status]),
    [
      ["firestore", "pass"],
      ["rtdb", "pass"],
      ["storage", "pass"],
    ],
  );
  assert.equal(result.coverage.backendProvider, "firebase");
  assert.equal(result.coverage.storageChecked, true);
  assert.ok(result.coverage.notes.some((n) => /unauthenticated attacker view/i.test(n)));
});

test("scanFirebaseProject differentiates sensitive vs non-sensitive collections and checks custom RTDB + Auth key", async () => {
  const result = await scanFirebaseProject(
    "open-app-02",
    "https://open-app-02-eu.firebasedatabase.app",
    "AIzaSyD1234567890abcdefghij",
    {
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.includes("/documents/users?")) {
          return jsonResponse({ documents: [{ name: "projects/open-app-02/databases/(default)/documents/users/u1" }] });
        }
        if (url.includes("/documents/posts?")) {
          return jsonResponse({ documents: [{ name: "projects/open-app-02/databases/(default)/documents/posts/p1" }] });
        }
        if (url.includes("/documents/orders?")) {
          return jsonResponse({ documents: [] });
        }
        if (url === "https://open-app-02-eu.firebasedatabase.app/.json?shallow=true") {
          return jsonResponse({ secrets: true, tokens: true });
        }
        if (url === "https://open-app-02-default-rtdb.firebaseio.com/.json?shallow=true") {
          return jsonResponse({});
        }
        if (url.includes("/v0/b/open-app-02.appspot.com/o")) {
          return jsonResponse({ items: [{ name: "exports/db.json" }] });
        }
        if (url.startsWith("https://identitytoolkit.googleapis.com/v1/projects?key=")) {
          return jsonResponse({ projectId: "open-app-02" });
        }
        return new Response(null, { status: 403 });
      },
      lookup: PUBLIC_LOOKUP,
    },
  );

  assert.equal(result.status, "completed");
  assert.equal(result.checksTotal, 4);
  assert.deepEqual(
    result.checkResults.map((c) => [c.key, c.status]),
    [
      ["firestore", "finding"],
      ["rtdb", "finding"],
      ["storage", "finding"],
      ["auth_settings", "pass"],
    ],
  );

  const usersFinding = result.findings.find((f) => f.affected_resource === "firestore:open-app-02:users");
  const postsFinding = result.findings.find((f) => f.affected_resource === "firestore:open-app-02:posts");
  const rtdbFinding = result.findings.find((f) => f.check_key === "firebase_rtdb_open_read");
  const storageFinding = result.findings.find((f) => f.check_key === "firebase_storage_public_bucket");

  assert.equal(usersFinding?.severity, "critical");
  assert.equal(postsFinding?.severity, "high");
  assert.equal(rtdbFinding?.affected_resource, "rtdb:open-app-02-eu.firebasedatabase.app");
  assert.equal(storageFinding?.affected_resource, "fb_storage:open-app-02.appspot.com");
});

test("scanFirebaseProject records partial status when probes fail and notes restricted Auth metadata", async () => {
  const result = await scanFirebaseProject(
    "partial-app-03",
    "https://partial-app-03.firebaseapp.com",
    "AIzaSyD1234567890abcdefghij",
    {
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.includes("firestore.googleapis.com")) {
          throw new Error("ETIMEDOUT");
        }
        if (url.includes("firebaseio.com")) {
          throw new Error("ECONNREFUSED");
        }
        if (url.includes("firebasestorage.googleapis.com")) {
          throw new Error("ECONNRESET");
        }
        if (url.includes("identitytoolkit.googleapis.com")) {
          return new Response(JSON.stringify({ error: { code: 403 } }), { status: 403 });
        }
        return new Response(null, { status: 404 });
      },
      lookup: PUBLIC_LOOKUP,
    },
  );

  assert.equal(result.status, "partial");
  assert.equal(result.checksErrored, 3);
  assert.equal(result.coverage.storageChecked, false);
  assert.ok(result.checkResults.every((c) => c.status === "error" && c.complete === false));
  assert.ok(result.coverage.notes.some((n) => /Identity Toolkit/i.test(n)));
});

// ---------------------------------------------------------------------------
// scanConvexDeployment — probe outcomes
// ---------------------------------------------------------------------------

test("scanConvexDeployment fails on invalid slug or unreachable deployment", async () => {
  const invalid = await scanConvexDeployment("xx", {
    fetchImpl: async () => new Response("ok", { status: 200 }),
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(invalid.status, "failed");
  assert.equal(invalid.checkResults[0].key, "convex_access");
  assert.equal(invalid.checkResults[0].status, "error");

  const unreachable = await scanConvexDeployment("convex:happy-otter-123", {
    fetchImpl: async () => {
      throw new Error("ECONNREFUSED");
    },
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(unreachable.status, "failed");
  assert.match(unreachable.error, /Convex deployment unreachable/i);
  assert.equal(unreachable.checksErrored, 1);
});

test("scanConvexDeployment passes when CORS does not combine wildcard/reflected origin with credentials", async () => {
  const result = await scanConvexDeployment("happy-otter-123", {
    fetchImpl: async (input) => {
      const url = String(input);
      if (url === "https://happy-otter-123.convex.cloud/version") {
        return new Response("1.0.0", { status: 200 });
      }
      if (url === "https://happy-otter-123.convex.site/") {
        return new Response("ok", {
          status: 200,
          headers: {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "false",
          },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
    lookup: PUBLIC_LOOKUP,
  });

  assert.equal(result.status, "completed");
  assert.equal(result.error, null);
  assert.equal(result.findings.length, 0);
  assert.equal(result.checksPassed, 2);
  assert.deepEqual(
    result.checkResults.map((c) => [c.key, c.status]),
    [
      ["convex_access", "pass"],
      ["http_actions_cors", "pass"],
    ],
  );
});

test("scanConvexDeployment flags wildcard or reflected CORS with credentials and handles partial HTTP probe errors", async () => {
  const wildcardWithCreds = await scanConvexDeployment("happy-otter-123", {
    fetchImpl: async (input) => {
      const url = String(input);
      if (url.endsWith("/version")) return new Response("ok", { status: 200 });
      return new Response("ok", {
        status: 200,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
        },
      });
    },
    lookup: PUBLIC_LOOKUP,
  });

  assert.equal(wildcardWithCreds.status, "completed");
  assert.equal(wildcardWithCreds.findings.length, 1);
  assert.equal(wildcardWithCreds.findings[0].check_key, "convex_http_cors_permissive");
  assert.equal(wildcardWithCreds.findings[0].severity, "high");
  assert.equal(wildcardWithCreds.checkResults[1].status, "finding");

  const siteError = await scanConvexDeployment("happy-otter-123", {
    fetchImpl: async (input) => {
      const url = String(input);
      if (url.endsWith("/version")) return new Response("ok", { status: 200 });
      throw new Error("ETIMEDOUT");
    },
    lookup: PUBLIC_LOOKUP,
  });

  assert.equal(siteError.status, "partial");
  assert.equal(siteError.checksPassed, 1);
  assert.equal(siteError.checksErrored, 1);
  assert.equal(siteError.checkResults[1].status, "error");
});

// ---------------------------------------------------------------------------
// scanPocketBaseProject — SSRF protection and probe outcomes
// ---------------------------------------------------------------------------

test("scanPocketBaseProject blocks private/SSRF targets before fetching", async () => {
  let called = false;
  const localResult = await scanPocketBaseProject("http://127.0.0.1:8090", {
    fetchImpl: async () => {
      called = true;
      return new Response(null, { status: 200 });
    },
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(called, false);
  assert.equal(localResult.status, "failed");
  assert.equal(localResult.checkResults[0].key, "pocketbase_access");
  assert.match(localResult.error, /Blocked/i);

  const dnsRebindResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: async () => {
      called = true;
      return new Response(null, { status: 200 });
    },
    lookup: PRIVATE_LOOKUP,
  });
  assert.equal(called, false);
  assert.equal(dnsRebindResult.status, "failed");
  assert.match(dnsRebindResult.error, /Blocked/i);
});

test("scanPocketBaseProject fails when /api/health errors and passes when collections are locked", async () => {
  const downResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: async () => {
      throw new Error("ECONNREFUSED");
    },
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(downResult.status, "failed");
  assert.match(downResult.error, /PocketBase \/api\/health failed/i);

  const lockedResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: async (input) => {
      const url = String(input);
      if (url === "https://pb.example.com/api/health") {
        return jsonResponse({ code: 200, message: "API is healthy." });
      }
      if (url.includes("/api/collections/posts/")) {
        return jsonResponse({ totalItems: 0, items: [] });
      }
      return jsonResponse({ code: 403, message: "Only superusers can perform this action." }, 403);
    },
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(lockedResult.status, "completed");
  assert.equal(lockedResult.findings.length, 0);
  assert.equal(lockedResult.checksPassed, 2);
  assert.deepEqual(
    lockedResult.checkResults.map((c) => [c.key, c.status]),
    [
      ["pocketbase_access", "pass"],
      ["collections", "pass"],
    ],
  );
});

test("scanPocketBaseProject scores sensitive vs non-sensitive collections and marks partial on probe errors", async () => {
  const openResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: async (input) => {
      const url = String(input);
      if (url === "https://pb.example.com/api/health") {
        return jsonResponse({ code: 200 });
      }
      if (url.includes("/collections/users/")) {
        return jsonResponse({ totalItems: 1, items: [{ id: "u1" }] });
      }
      if (url.includes("/collections/files/")) {
        return jsonResponse({ items: [{ id: "f1" }, { id: "f2" }] });
      }
      return jsonResponse({ code: 403 }, 403);
    },
    lookup: PUBLIC_LOOKUP,
  });

  assert.equal(openResult.status, "completed");
  assert.equal(openResult.findings.length, 2);
  assert.equal(openResult.checkResults[1].status, "finding");

  const usersFinding = openResult.findings.find((f) => f.affected_resource === "pocketbase:pb.example.com:users");
  const filesFinding = openResult.findings.find((f) => f.affected_resource === "pocketbase:pb.example.com:files");
  assert.equal(usersFinding?.severity, "critical");
  assert.match(usersFinding?.title ?? "", /1 record without auth/);
  assert.equal(filesFinding?.severity, "high");
  assert.match(filesFinding?.title ?? "", /2 records without auth/);

  const partialResult = await scanPocketBaseProject("https://pb.example.com", {
    fetchImpl: async (input) => {
      if (String(input).endsWith("/api/health")) {
        return jsonResponse({ code: 200 });
      }
      throw new Error("ECONNRESET");
    },
    lookup: PUBLIC_LOOKUP,
  });
  assert.equal(partialResult.status, "partial");
  assert.equal(partialResult.checksPassed, 1);
  assert.equal(partialResult.checksErrored, 1);
  assert.equal(partialResult.checkResults[1].key, "collections");
  assert.equal(partialResult.checkResults[1].status, "error");
});
