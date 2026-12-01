import { ensureSafeFetchUrl, fetchWithTimeout } from "./checks.mjs";

const FIREBASE_PROJECT_ID_RE = /^[a-z0-9][a-z0-9-]{4,34}[a-z0-9]$/;
const CONVEX_SLUG_RE = /^[a-z0-9][a-z0-9-]{2,60}[a-z0-9]$/;

export const PUBLIC_PROBE_SENTINEL = "public-attacker-view";

function finding(check_key, title, severity, detail, extra = {}) {
  return { check_key, title, severity, detail, ...extra };
}

function outcome(key, label, status, error = null) {
  const entry = {
    key,
    label,
    status,
    complete: status === "pass" || status === "finding",
  };
  if (error) entry.error = error;
  return entry;
}

function failedBackendResult(key, label, message) {
  return {
    findings: [],
    status: "failed",
    error: message,
    checkResults: [outcome(key, label, "error", message)],
    checksTotal: 1,
    checksPassed: 0,
    checksErrored: 1,
    checksSkipped: 0,
    coverage: {
      notes: [message],
    },
  };
}

export function parseBackendRef(rawRef) {
  const value = String(rawRef ?? "").trim();
  const idx = value.indexOf(":");
  if (idx > 0) {
    const provider = value.slice(0, idx).toLowerCase();
    const target = value.slice(idx + 1);
    if (provider === "firebase" || provider === "convex" || provider === "pocketbase") {
      return { provider, target };
    }
  }
  return { provider: "supabase", target: value };
}

export function normalizeBackendConnectionInput(input = {}) {
  const provider = String(input?.backendProvider ?? "supabase")
    .trim()
    .toLowerCase();

  if (provider === "firebase") {
    const projectId = String(input?.projectRef ?? input?.projectId ?? "")
      .trim()
      .toLowerCase()
      .replace(/\.firebaseapp\.com$/i, "");
    if (!FIREBASE_PROJECT_ID_RE.test(projectId)) {
      throw new Error(
        "Enter a valid Firebase project ID (6–36 lowercase letters, digits, or hyphens).",
      );
    }

    const rawApiKey = String(input?.apiKey ?? "").trim();
    if (/private_key|client_email|"type"\s*:\s*"service_account"/i.test(rawApiKey)) {
      throw new Error(
        "Bulwark is strictly read-only — never paste a Firebase service-account JSON key. Leave the key blank or provide only the public web API key (AIza…).",
      );
    }
    if (rawApiKey && rawApiKey !== PUBLIC_PROBE_SENTINEL && !/^AIza[0-9A-Za-z_-]{20,}$/.test(rawApiKey)) {
      throw new Error(
        "Firebase web API key is optional; if provided, use the public browser key starting with AIza….",
      );
    }

    let rtdbOrigin = "";
    const rawDbUrl = String(input?.projectUrl ?? input?.databaseUrl ?? "").trim();
    if (rawDbUrl) {
      let parsed;
      try {
        parsed = new URL(rawDbUrl);
      } catch {
        throw new Error("Invalid Firebase Realtime Database URL.");
      }
      if (
        parsed.protocol !== "https:" ||
        !/\.(?:firebaseio\.com|firebasedatabase\.app)$/i.test(parsed.hostname)
      ) {
        throw new Error(
          "Firebase Realtime Database URL must be an https://*.firebaseio.com or *.firebasedatabase.app origin.",
        );
      }
      rtdbOrigin = parsed.origin.toLowerCase();
    }

    return {
      backendProvider: "firebase",
      projectRef: `firebase:${projectId}`,
      projectUrl: rtdbOrigin || `https://${projectId}.firebaseapp.com`,
      apiKey: rawApiKey || PUBLIC_PROBE_SENTINEL,
    };
  }

  if (provider === "convex") {
    const rawSlug = String(input?.projectRef ?? input?.deploymentSlug ?? "")
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//i, "")
      .replace(/\.(?:convex\.cloud|convex\.site).*$/i, "");
    if (!CONVEX_SLUG_RE.test(rawSlug)) {
      throw new Error(
        "Enter your Convex deployment slug (for example `happy-otter-123` from `https://happy-otter-123.convex.cloud`).",
      );
    }
    const rawKey = String(input?.apiKey ?? "").trim();
    if (/^(?:prod:|dev:|preview:)/i.test(rawKey)) {
      throw new Error(
        "Bulwark is strictly read-only — do not paste a Convex deploy key (`prod:...`). No admin key is required.",
      );
    }
    return {
      backendProvider: "convex",
      projectRef: `convex:${rawSlug}`,
      projectUrl: `https://${rawSlug}.convex.cloud`,
      apiKey: PUBLIC_PROBE_SENTINEL,
    };
  }

  if (provider === "pocketbase") {
    const rawUrl = String(input?.projectUrl ?? input?.projectRef ?? "").trim();
    const withProto = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    let parsed;
    try {
      parsed = new URL(withProto);
    } catch {
      throw new Error("Enter a valid PocketBase https:// URL (for example `https://pb.example.com`).");
    }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
      throw new Error("PocketBase URL must use https:// without embedded credentials.");
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      /^(?:127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host)
    ) {
      throw new Error("PocketBase host must be a publicly reachable domain.");
    }
    return {
      backendProvider: "pocketbase",
      projectRef: `pocketbase:${host}`,
      projectUrl: parsed.origin.toLowerCase(),
      apiKey: PUBLIC_PROBE_SENTINEL,
    };
  }

  throw new Error(`Unsupported backend provider: ${provider}`);
}

// ============================================================================
// 1. Firebase Project Scanner (Firestore + Realtime DB + Cloud Storage + Auth)
// ============================================================================

const FIRESTORE_SENSITIVE_COLLECTIONS = new Set([
  "users",
  "profiles",
  "accounts",
  "customers",
  "orders",
  "messages",
  "admins",
  "settings",
]);

export async function scanFirebaseProject(projectId, projectUrl, apiKey, opts = {}) {
  const { fetchImpl = fetch, lookup } = opts;
  const cleanId = String(projectId ?? "")
    .trim()
    .toLowerCase()
    .replace(/^firebase:/, "");
  if (!FIREBASE_PROJECT_ID_RE.test(cleanId)) {
    return failedBackendResult("firebase_access", "Project validation", "Invalid Firebase project ID.");
  }

  const lookupOpt = lookup ? { lookup } : {};
  const consoleBase = `https://console.firebase.google.com/project/${cleanId}`;
  const findings = [];
  const errors = [];
  const notes = [];
  const checkResults = [];

  // --- Cloud Firestore unauthenticated collection check (0 field bytes read) ---
  const collections = ["users", "profiles", "accounts", "customers", "orders", "messages", "posts", "settings"];
  const fsProbes = await Promise.all(
    collections.map(async (col) => {
      const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(cleanId)}/databases/(default)/documents/${col}?pageSize=1&mask.fieldPaths=__name__`;
      const res = await fetchWithTimeout(url, {
        timeout: 8000,
        maxBytes: 128_000,
        headers: { accept: "application/json" },
        fetch: fetchImpl,
        ...lookupOpt,
      });
      return { col, res };
    }),
  );

  let firestoreErrors = 0;
  let openCollections = 0;
  for (const { col, res } of fsProbes) {
    if (res.error) {
      firestoreErrors += 1;
      continue;
    }
    if (!res.ok || !res.body) continue;
    try {
      const json = JSON.parse(res.body);
      if (Array.isArray(json?.documents) && json.documents.length > 0) {
        openCollections += 1;
        const sensitive = FIRESTORE_SENSITIVE_COLLECTIONS.has(col);
        findings.push(
          finding(
            "firebase_firestore_open_collection",
            `Cloud Firestore collection \`${col}\` is publicly readable without auth`,
            sensitive ? "critical" : "high",
            `Unauthenticated callers can list documents in Cloud Firestore collection \`${col}\` on Firebase project \`${cleanId}\` (typically caused by leaving Test Mode \`allow read, write: if true;\` active).`,
            {
              url: `${consoleBase}/firestore/rules`,
              evidence: `GET /documents/${col}?pageSize=1&mask.fieldPaths=__name__ → HTTP 200`,
              affected_resource: `firestore:${cleanId}:${col}`,
              confidence: "high",
              what_it_does_not_prove:
                "Bulwark requested `mask.fieldPaths=__name__` with `pageSize=1` and never downloaded document field contents.",
              remediation: `Restrict \`match /${col}/{docId}\` in Cloud Firestore Rules to \`request.auth != null\` and scope reads to the document owner.`,
            },
          ),
        );
      }
    } catch {
      // Ignore malformed JSON.
    }
  }

  if (firestoreErrors === collections.length) {
    checkResults.push(outcome("firestore", "Cloud Firestore rules", "error", "Firestore probes timed out."));
    errors.push("Cloud Firestore probes could not complete.");
  } else {
    checkResults.push(
      outcome("firestore", "Cloud Firestore rules", openCollections > 0 ? "finding" : "pass"),
    );
  }

  // --- Firebase Realtime Database check (shallow metadata only) ---
  const rtdbCandidates = new Set([`https://${cleanId}-default-rtdb.firebaseio.com`]);
  if (projectUrl && /\.(?:firebaseio\.com|firebasedatabase\.app)$/i.test(new URL(projectUrl).hostname)) {
    rtdbCandidates.add(new URL(projectUrl).origin.toLowerCase());
  }

  let rtdbError = null;
  let rtdbOpen = false;
  for (const origin of rtdbCandidates) {
    const res = await fetchWithTimeout(`${origin}/.json?shallow=true`, {
      timeout: 7000,
      maxBytes: 256_000,
      headers: { accept: "application/json" },
      fetch: fetchImpl,
      ...lookupOpt,
    });
    if (res.error) {
      rtdbError = res.error;
      continue;
    }
    if (res.ok && res.body) {
      try {
        const parsed = JSON.parse(res.body);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const keys = Object.keys(parsed);
          if (keys.length > 0) {
            rtdbOpen = true;
            findings.push(
              finding(
                "firebase_rtdb_open_read",
                `Firebase Realtime Database allows unauthenticated root reads (${keys.slice(0, 3).join(", ")})`,
                "critical",
                `\`${origin}/.json?shallow=true\` returned ${keys.length} top-level database node(s) without authentication. Anyone with the project URL can read your Realtime Database.`,
                {
                  url: `${consoleBase}/database`,
                  evidence: `${origin}/.json?shallow=true · ${keys.length} root key(s)`,
                  affected_resource: `rtdb:${new URL(origin).hostname}`,
                  confidence: "high",
                  what_it_does_not_prove:
                    "Bulwark used `shallow=true` and did not download nested values.",
                  remediation:
                    "Update Realtime Database Rules so `.read` and `.write` require `auth != null` and scope paths by `$uid === auth.uid`.",
                },
              ),
            );
          }
        }
      } catch {
        // Ignore non-JSON body.
      }
    }
  }
  if (rtdbError && !rtdbOpen) {
    checkResults.push(outcome("rtdb", "Realtime Database", "error", rtdbError));
    errors.push(`Realtime Database probe: ${rtdbError}`);
  } else {
    checkResults.push(outcome("rtdb", "Realtime Database", rtdbOpen ? "finding" : "pass"));
  }

  // --- Firebase Cloud Storage bucket listing check ---
  const buckets = [`${cleanId}.firebasestorage.app`, `${cleanId}.appspot.com`];
  let storageOpen = false;
  let storageErr = null;
  for (const bucket of buckets) {
    const res = await fetchWithTimeout(
      `https://firebasestorage.googleapis.com/v0/b/${encodeURIComponent(bucket)}/o?maxResults=1`,
      {
        timeout: 7000,
        maxBytes: 128_000,
        headers: { accept: "application/json" },
        fetch: fetchImpl,
        ...lookupOpt,
      },
    );
    if (res.error) {
      storageErr = res.error;
      continue;
    }
    if (res.ok && res.body) {
      try {
        const json = JSON.parse(res.body);
        if (Array.isArray(json?.items) && json.items.length > 0) {
          storageOpen = true;
          findings.push(
            finding(
              "firebase_storage_public_bucket",
              `Firebase Cloud Storage bucket is publicly listable: ${bucket}`,
              "high",
              `Unauthenticated callers can list uploaded object names in Firebase Storage bucket \`${bucket}\`. Attackers can enumerate and download user uploads.`,
              {
                url: `${consoleBase}/storage/rules`,
                evidence: `GET /v0/b/${bucket}/o?maxResults=1 → HTTP 200`,
                affected_resource: `fb_storage:${bucket}`,
                confidence: "high",
                what_it_does_not_prove:
                  "Listing object metadata does not download file bytes, and public asset buckets may be intentional.",
                remediation:
                  "Restrict `allow list, read` in Firebase Storage Rules to authenticated owners or specific public prefixes.",
              },
            ),
          );
        }
      } catch {
        // Ignore non-JSON.
      }
    }
  }
  if (storageErr && !storageOpen) {
    checkResults.push(outcome("storage", "Cloud Storage buckets", "error", storageErr));
    errors.push(`Firebase Storage probe: ${storageErr}`);
  } else {
    checkResults.push(outcome("storage", "Cloud Storage buckets", storageOpen ? "finding" : "pass"));
  }

  // --- Optional Firebase Auth config check (when public web API key supplied) ---
  if (apiKey && apiKey !== PUBLIC_PROBE_SENTINEL && apiKey.startsWith("AIza")) {
    const authRes = await fetchWithTimeout(
      `https://identitytoolkit.googleapis.com/v1/projects?key=${encodeURIComponent(apiKey)}`,
      {
        timeout: 7000,
        maxBytes: 128_000,
        headers: { accept: "application/json" },
        fetch: fetchImpl,
        ...lookupOpt,
      },
    );
    if (authRes.error) {
      checkResults.push(outcome("auth_settings", "Firebase Auth config", "error", authRes.error));
      errors.push(`Firebase Auth check: ${authRes.error}`);
    } else if (authRes.ok) {
      checkResults.push(outcome("auth_settings", "Firebase Auth config", "pass"));
    } else {
      notes.push("Firebase Identity Toolkit project metadata is restricted on this web key.");
    }
  } else {
    notes.push(
      "Firestore, Realtime Database, and Storage were probed from an unauthenticated attacker view (0 bytes of user field data read).",
    );
  }

  const checksPassed = checkResults.filter((c) => c.status === "pass").length;
  const checksErrored = checkResults.filter((c) => c.status === "error").length;
  const checksSkipped = checkResults.filter((c) => c.status === "not_checked").length;

  return {
    findings,
    status: checksErrored || checksSkipped ? "partial" : "completed",
    error: errors.length ? errors.join("; ") : null,
    checkResults,
    checksTotal: checkResults.length,
    checksPassed,
    checksErrored,
    checksSkipped,
    coverage: {
      backendProvider: "firebase",
      tablesInspected: collections.length,
      storageChecked: !storageErr,
      notes,
    },
  };
}

// ============================================================================
// 2. Convex Deployment Scanner (.convex.cloud + .convex.site HTTP Actions)
// ============================================================================

export async function scanConvexDeployment(rawSlug, opts = {}) {
  const { fetchImpl = fetch, lookup } = opts;
  const slug = String(rawSlug ?? "")
    .trim()
    .toLowerCase()
    .replace(/^convex:/, "");
  if (!CONVEX_SLUG_RE.test(slug)) {
    return failedBackendResult("convex_access", "Deployment validation", "Invalid Convex deployment slug.");
  }

  const lookupOpt = lookup ? { lookup } : {};
  const cloudOrigin = `https://${slug}.convex.cloud`;
  const siteOrigin = `https://${slug}.convex.site`;
  const findings = [];
  const errors = [];
  const checkResults = [];

  const reachRes = await fetchWithTimeout(`${cloudOrigin}/version`, {
    timeout: 8000,
    maxBytes: 64_000,
    fetch: fetchImpl,
    ...lookupOpt,
  });
  if (reachRes.error) {
    return failedBackendResult(
      "convex_access",
      "Convex deployment reachability",
      `Convex deployment unreachable: ${reachRes.error}`,
    );
  }
  checkResults.push(outcome("convex_access", "Convex deployment reachability", "pass"));

  const probeOrigin = "https://bulwark-cors-probe.example";
  const httpRes = await fetchWithTimeout(`${siteOrigin}/`, {
    timeout: 8000,
    maxBytes: 64_000,
    headers: { origin: probeOrigin },
    fetch: fetchImpl,
    ...lookupOpt,
  });
  if (httpRes.error) {
    checkResults.push(outcome("http_actions_cors", "HTTP actions CORS", "error", httpRes.error));
    errors.push(`Convex HTTP actions probe: ${httpRes.error}`);
  } else {
    const allow = httpRes.headers?.["access-control-allow-origin"] ?? "";
    const creds = String(httpRes.headers?.["access-control-allow-credentials"] ?? "").toLowerCase();
    if ((allow === "*" || allow === probeOrigin) && creds === "true") {
      findings.push(
        finding(
          "convex_http_cors_permissive",
          `Convex HTTP action allows arbitrary Origin with credentials: ${slug}`,
          "high",
          `\`${siteOrigin}\` reflects arbitrary \`Origin\` headers (or \`*\`) alongside \`Access-Control-Allow-Credentials: true\`, allowing third-party sites to read authenticated HTTP action responses.`,
          {
            url: "https://dashboard.convex.dev/",
            evidence: `${siteOrigin} · access-control-allow-origin=${allow}, allow-credentials=true`,
            affected_resource: `convex_http:${slug}`,
            confidence: "high",
            remediation:
              "Restrict `Access-Control-Allow-Origin` in `convex/http.ts` to your exact production frontend origin.",
          },
        ),
      );
      checkResults.push(outcome("http_actions_cors", "HTTP actions CORS", "finding"));
    } else {
      checkResults.push(outcome("http_actions_cors", "HTTP actions CORS", "pass"));
    }
  }

  const checksPassed = checkResults.filter((c) => c.status === "pass").length;
  const checksErrored = checkResults.filter((c) => c.status === "error").length;

  return {
    findings,
    status: checksErrored ? "partial" : "completed",
    error: errors.length ? errors.join("; ") : null,
    checkResults,
    checksTotal: checkResults.length,
    checksPassed,
    checksErrored,
    checksSkipped: 0,
    coverage: {
      backendProvider: "convex",
      notes: [
        "Connect your GitHub repository alongside Convex so Bulwark also verifies `ctx.auth.getUserIdentity()` inside `convex/*.ts` mutations and actions.",
      ],
    },
  };
}

// ============================================================================
// 3. PocketBase Backend Scanner (SSRF-hardened unauthenticated API surface)
// ============================================================================

const POCKETBASE_SENSITIVE_COLLECTIONS = new Set([
  "users",
  "profiles",
  "accounts",
  "customers",
  "orders",
  "messages",
]);

export async function scanPocketBaseProject(projectUrl, opts = {}) {
  const { fetchImpl = fetch, lookup } = opts;
  const lookupOpt = lookup ? { lookup } : {};

  let safeBase;
  try {
    const checked = await ensureSafeFetchUrl(projectUrl, lookupOpt);
    safeBase = new URL(checked).origin;
  } catch (err) {
    return failedBackendResult("pocketbase_access", "PocketBase reachability", err.message);
  }

  const health = await fetchWithTimeout(`${safeBase}/api/health`, {
    timeout: 8000,
    maxBytes: 64_000,
    headers: { accept: "application/json" },
    fetch: fetchImpl,
    ...lookupOpt,
  });
  if (health.error || health.status === null) {
    return failedBackendResult(
      "pocketbase_access",
      "PocketBase reachability",
      `PocketBase /api/health failed: ${health.error ?? "no response"}`,
    );
  }

  const findings = [];
  const errors = [];
  const checkResults = [outcome("pocketbase_access", "PocketBase reachability", "pass")];
  const host = new URL(safeBase).hostname;

  const collections = ["users", "profiles", "accounts", "orders", "messages", "posts", "files"];
  const probes = await Promise.all(
    collections.map(async (col) => {
      const res = await fetchWithTimeout(
        `${safeBase}/api/collections/${encodeURIComponent(col)}/records?perPage=1&fields=id`,
        {
          timeout: 7000,
          maxBytes: 128_000,
          headers: { accept: "application/json" },
          fetch: fetchImpl,
          ...lookupOpt,
        },
      );
      return { col, res };
    }),
  );

  let probeErrors = 0;
  let openCollections = 0;
  for (const { col, res } of probes) {
    if (res.error) {
      probeErrors += 1;
      continue;
    }
    if (!res.ok || !res.body) continue;
    try {
      const json = JSON.parse(res.body);
      const total = Number(json?.totalItems ?? (Array.isArray(json?.items) ? json.items.length : 0));
      if (total > 0) {
        openCollections += 1;
        const sensitive = POCKETBASE_SENSITIVE_COLLECTIONS.has(col);
        findings.push(
          finding(
            "pocketbase_public_collection",
            `PocketBase collection \`${col}\` exposes ${total} record${total === 1 ? "" : "s"} without auth`,
            sensitive ? "critical" : "high",
            `PocketBase collection \`${col}\` at \`${safeBase}\` has an open List/View API rule (empty string \`""\` instead of locked \`null\` or \`@request.auth.id != ""\`), exposing ${total} record${total === 1 ? "" : "s"} to unauthenticated visitors.`,
            {
              url: `${safeBase}/_/`,
              evidence: `GET /api/collections/${col}/records?perPage=1&fields=id → totalItems=${total}`,
              affected_resource: `pocketbase:${host}:${col}`,
              confidence: "high",
              what_it_does_not_prove:
                "Bulwark requested `fields=id&perPage=1` and never downloaded record field values.",
              remediation: `Open PocketBase Admin → Collections → \`${col}\` → API Rules and set List/View rules to \`@request.auth.id != ""\` (or \`id = @request.auth.id\`).`,
            },
          ),
        );
      }
    } catch {
      // Ignore non-JSON.
    }
  }

  if (probeErrors === collections.length) {
    checkResults.push(outcome("collections", "Collection API rules", "error", "Collection probes failed."));
    errors.push("PocketBase collection probes failed.");
  } else {
    checkResults.push(
      outcome("collections", "Collection API rules", openCollections > 0 ? "finding" : "pass"),
    );
  }

  const checksPassed = checkResults.filter((c) => c.status === "pass").length;
  const checksErrored = checkResults.filter((c) => c.status === "error").length;

  return {
    findings,
    status: checksErrored ? "partial" : "completed",
    error: errors.length ? errors.join("; ") : null,
    checkResults,
    checksTotal: checkResults.length,
    checksPassed,
    checksErrored,
    checksSkipped: 0,
    coverage: {
      backendProvider: "pocketbase",
      tablesInspected: collections.length,
      notes: ["Probed PocketBase collection List API rules using zero-field (`fields=id`) count checks."],
    },
  };
}
