import { isShipBlocker } from "./scanOutcomes.ts";
import {
  findingBelongsToSite,
  formatBackendBadge,
  resolveSiteLinkedAssets,
} from "./siteBindings.ts";
import type { ConnectionRow, FindingRow, ScanRow, Severity, SiteRow } from "./workspace.ts";

export type PostureGrade = {
  score: number | null;
  grade: "A" | "B" | "C" | "D" | "F" | "—";
  label: string;
  tone: "healthy" | "low" | "medium" | "high" | "critical";
  shipBlockers: number;
  openFindings: number;
  resolvedCount: number;
};

export type ControlStatus = "pass" | "action_needed" | "not_scanned";

export type ComplianceControlRow = {
  id: string;
  code: string;
  title: string;
  description: string;
  status: ControlStatus;
  openCount: number;
  blockerCount: number;
  coverageNote: string;
};

export type UnifiedAssetRow = {
  key: string;
  kind: "website" | "github" | "supabase" | "firebase" | "convex" | "pocketbase";
  name: string;
  statusLabel: string;
  lastCheckedAt: string | null;
  openFindings: number;
  linkedTo: string[];
};

const PENALTY_BY_SEVERITY: Record<Severity, number> = {
  critical: 28,
  high: 16,
  medium: 7,
  low: 2,
  info: 0,
};

export function computePostureGrade({
  sites,
  connections,
  findings,
  scans,
}: {
  sites: SiteRow[];
  connections: ConnectionRow[];
  findings: FindingRow[];
  scans: ScanRow[];
}): PostureGrade {
  const hasScannedSite = sites.some((s) => Boolean(s.last_scan_at));
  const hasScannedPlatform =
    connections.some((c) => c.lastScanStatus === "completed" || c.lastScanStatus === "partial") ||
    scans.some((s) => s.status === "completed" || s.status === "partial");

  const open = findings.filter((f) => f.status === "open");
  const resolvedCount = findings.filter((f) => f.status === "resolved").length;
  const shipBlockers = open.filter(isShipBlocker).length;

  if (!hasScannedSite && !hasScannedPlatform) {
    return {
      score: null,
      grade: "—",
      label: "Awaiting first completed scan",
      tone: "medium",
      shipBlockers,
      openFindings: open.length,
      resolvedCount,
    };
  }

  let penalty = 0;
  for (const f of open) {
    penalty += PENALTY_BY_SEVERITY[f.severity] ?? 0;
  }
  // Never award an A when an active Ship-blocker is open.
  if (shipBlockers > 0 && penalty < 18) penalty = 18;

  const score = Math.max(0, Math.min(100, 100 - penalty));
  if (score >= 90 && shipBlockers === 0) {
    return {
      score,
      grade: "A",
      label: "Launch-ready posture",
      tone: "healthy",
      shipBlockers,
      openFindings: open.length,
      resolvedCount,
    };
  }
  if (score >= 78 && shipBlockers === 0) {
    return {
      score,
      grade: "B",
      label: "Good posture · minor hardening open",
      tone: "healthy",
      shipBlockers,
      openFindings: open.length,
      resolvedCount,
    };
  }
  if (score >= 60) {
    return {
      score,
      grade: "C",
      label: shipBlockers > 0 ? "Ship-blocker needs attention" : "Moderate configuration gaps",
      tone: shipBlockers > 0 ? "high" : "medium",
      shipBlockers,
      openFindings: open.length,
      resolvedCount,
    };
  }
  if (score >= 40) {
    return {
      score,
      grade: "D",
      label: "High exposure risk",
      tone: "high",
      shipBlockers,
      openFindings: open.length,
      resolvedCount,
    };
  }
  return {
    score,
    grade: "F",
    label: "Critical active exposure — contain before launch",
    tone: "critical",
    shipBlockers,
    openFindings: open.length,
    resolvedCount,
  };
}

function matchesControl(controlId: string, checkKey: string): boolean {
  switch (controlId) {
    case "A01":
      return (
        checkKey === "supabase_anon_readable_table" ||
        checkKey === "site_supabase_anon_exposure" ||
        checkKey === "site_firebase_open_db" ||
        checkKey === "firestore_open_rules" ||
        checkKey === "firebase_firestore_open_collection" ||
        checkKey === "firebase_rtdb_open_read" ||
        checkKey === "firebase_storage_public_bucket" ||
        checkKey === "pocketbase_public_collection" ||
        checkKey === "convex_unauthenticated_mutation" ||
        checkKey === "server_action_unauthenticated_mutation" ||
        checkKey === "convex_http_cors_permissive" ||
        checkKey === "supabase_table_no_rls" ||
        checkKey === "supabase_table_permissive_policy" ||
        checkKey === "supabase_migration_missing_rls" ||
        checkKey === "supabase_public_storage" ||
        checkKey === "supabase_anon_rpc_exposed" ||
        checkKey === "cors_wildcard_credentials" ||
        checkKey === "cors_reflects_origin" ||
        checkKey === "vercel_wildcard_cors_credentials" ||
        checkKey === "netlify_wildcard_cors_credentials" ||
        checkKey === "ai_route_without_auth"
      );
    case "A02":
      return (
        checkKey.startsWith("secret_") ||
        checkKey.startsWith("history_secret_") ||
        checkKey === "client_exposed_secret_env" ||
        checkKey === "exposed_env" ||
        checkKey === "exposed_env_local" ||
        checkKey === "exposed_config_file" ||
        checkKey.startsWith("tls_") ||
        checkKey === "header_hsts" ||
        checkKey === "hsts_short_max_age" ||
        checkKey === "mixed_content" ||
        checkKey === "stripe_test_key_in_production" ||
        checkKey === "gitignore_missing_env"
      );
    case "A03":
      return (
        checkKey === "sql_raw_interpolation" ||
        checkKey === "command_injection_exec" ||
        checkKey === "header_csp" ||
        checkKey === "csp_unsafe_inline" ||
        checkKey === "csp_unsafe_eval" ||
        checkKey === "csp_wildcard"
      );
    case "A05":
      return (
        checkKey === "exposed_git" ||
        checkKey === "exposed_backup_sql" ||
        checkKey === "exposed_db_sql" ||
        checkKey === "exposed_phpinfo" ||
        checkKey === "exposed_ds_store" ||
        checkKey === "exposed_source_map" ||
        checkKey === "exposed_api_docs" ||
        checkKey === "graphql_introspection_enabled" ||
        checkKey === "directory_listing" ||
        checkKey === "dns_dangling_cname" ||
        checkKey === "dns_no_ns" ||
        checkKey === "dns_no_spf" ||
        checkKey === "dns_no_dmarc" ||
        checkKey === "server_banner" ||
        checkKey === "header_nosniff" ||
        checkKey === "header_referrer" ||
        checkKey === "xfo_allowall" ||
        checkKey === "csp_frame_ancestors_wildcard" ||
        checkKey.startsWith("dockerfile_") ||
        checkKey === "compose_root_user"
      );
    case "A06":
      return checkKey.startsWith("dep_vuln_") || checkKey === "dep_unpinned";
    case "A07":
      return (
        checkKey === "jwt_decode_without_verify" ||
        checkKey === "supabase_function_unverified_jwt" ||
        checkKey === "supabase_auth_autoconfirm_enabled" ||
        checkKey === "supabase_anonymous_auth_enabled" ||
        checkKey === "cookie_flags"
      );
    case "A08":
      return (
        checkKey === "compromised_script_source" ||
        checkKey === "third_party_script_no_sri" ||
        checkKey === "webhook_missing_signature_verification" ||
        checkKey.startsWith("workflow_") ||
        checkKey === "defacement_marker" ||
        checkKey === "content_replaced"
      );
    case "A10":
      return checkKey === "ssrf_unvalidated_fetch";
    default:
      return false;
  }
}

export function buildOwaspControlMatrix({
  sites,
  connections,
  findings,
  scans,
}: {
  sites: SiteRow[];
  connections: ConnectionRow[];
  findings: FindingRow[];
  scans: ScanRow[];
}): ComplianceControlRow[] {
  const hasWebScan =
    sites.some((s) => Boolean(s.last_scan_at)) ||
    scans.some((s) => !s.platform && (s.status === "completed" || s.status === "partial"));
  const hasGitHubScan =
    connections.some(
      (c) => c.type === "github" && (c.lastScanStatus === "completed" || c.lastScanStatus === "partial"),
    ) || scans.some((s) => s.platform === "github" && (s.status === "completed" || s.status === "partial"));
  const hasSupabaseScan =
    connections.some(
      (c) => c.type === "supabase" && (c.lastScanStatus === "completed" || c.lastScanStatus === "partial"),
    ) || scans.some((s) => s.platform === "supabase" && (s.status === "completed" || s.status === "partial"));

  const open = findings.filter((f) => f.status === "open" && f.severity !== "info");

  const specs: Array<{
    id: string;
    code: string;
    title: string;
    description: string;
    covered: boolean;
    coveredLabel: string;
    missingLabel: string;
  }> = [
    {
      id: "A01",
      code: "OWASP A01",
      title: "Broken Access Control & Database Exposure",
      description: "Supabase RLS & anon table probes, Firebase rules, public Storage buckets, CORS, and AI route auth.",
      covered: hasWebScan || hasGitHubScan || hasSupabaseScan,
      coveredLabel: [
        hasWebScan ? "Website" : null,
        hasSupabaseScan ? "Supabase" : null,
        hasGitHubScan ? "GitHub" : null,
      ]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Run a website, Supabase, or GitHub scan",
    },
    {
      id: "A02",
      code: "OWASP A02",
      title: "Cryptographic & Secret Protection",
      description: "Leaked API keys & DB URIs in JS chunks/git history, TLS certificate trust/expiry, HSTS, and `.gitignore`.",
      covered: hasWebScan || hasGitHubScan,
      coveredLabel: [hasWebScan ? "Website" : null, hasGitHubScan ? "GitHub" : null]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Scan a live website or GitHub repository",
    },
    {
      id: "A03",
      code: "OWASP A03",
      title: "Injection & Execution Defense",
      description: "Raw SQL string interpolation, shell command `exec` injection, and Content-Security-Policy XSS guards.",
      covered: hasWebScan || hasGitHubScan,
      coveredLabel: [hasWebScan ? "Website CSP" : null, hasGitHubScan ? "GitHub AST/regex" : null]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Scan a website or GitHub repository",
    },
    {
      id: "A05",
      code: "OWASP A05",
      title: "Security Configuration & Attack Surface",
      description: "Subdomain takeover CNAMEs, exposed `.env`/`.git`/SQL/source maps, OpenAPI/GraphQL, SPF/DMARC, and framing.",
      covered: hasWebScan || hasGitHubScan,
      coveredLabel: [hasWebScan ? "Website" : null, hasGitHubScan ? "Infra configs" : null]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Verify and scan a domain",
    },
    {
      id: "A06",
      code: "OWASP A06",
      title: "Vulnerable & Outdated Dependencies",
      description: "OSV.dev advisory lookup across npm, pnpm, Yarn, pip, Poetry, and uv lockfiles.",
      covered: hasGitHubScan,
      coveredLabel: "GitHub lockfiles (OSV.dev)",
      missingLabel: "Connect GitHub to verify lockfiles",
    },
    {
      id: "A07",
      code: "OWASP A07",
      title: "Authentication & Session Integrity",
      description: "Unverified `jwt.decode`, Edge Function `verify_jwt`, Supabase email `autoconfirm`/anon JWTs, and cookies.",
      covered: hasWebScan || hasGitHubScan || hasSupabaseScan,
      coveredLabel: [
        hasWebScan ? "Cookies" : null,
        hasSupabaseScan ? "Supabase Auth" : null,
        hasGitHubScan ? "JWT routes" : null,
      ]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Run a website, Supabase, or GitHub scan",
    },
    {
      id: "A08",
      code: "OWASP A08",
      title: "Software, Webhook & Script Supply-Chain Integrity",
      description: "Compromised `<script>` IoC hosts, CDN Subresource Integrity, webhook HMAC checks, and CI workflow pinning.",
      covered: hasWebScan || hasGitHubScan,
      coveredLabel: [hasWebScan ? "Live scripts" : null, hasGitHubScan ? "Webhooks & CI" : null]
        .filter(Boolean)
        .join(" + "),
      missingLabel: "Scan a website or GitHub repository",
    },
    {
      id: "A10",
      code: "OWASP A10",
      title: "Server-Side Request Forgery (SSRF)",
      description: "Detects server routes and actions passing unvalidated request URLs directly into outbound `fetch`/HTTP clients.",
      covered: hasGitHubScan,
      coveredLabel: "GitHub server routes",
      missingLabel: "Connect GitHub to inspect server routes",
    },
  ];

  return specs.map((spec) => {
    const matched = open.filter((f) => matchesControl(spec.id, f.check_key));
    const blockerCount = matched.filter(isShipBlocker).length;
    if (!spec.covered && matched.length === 0) {
      return {
        id: spec.id,
        code: spec.code,
        title: spec.title,
        description: spec.description,
        status: "not_scanned",
        openCount: 0,
        blockerCount: 0,
        coverageNote: spec.missingLabel,
      };
    }
    return {
      id: spec.id,
      code: spec.code,
      title: spec.title,
      description: spec.description,
      status: matched.length > 0 ? "action_needed" : "pass",
      openCount: matched.length,
      blockerCount,
      coverageNote: spec.coveredLabel || "Scanned",
    };
  });
}

function slugToken(domainOrRepo: string): string {
  const lower = domainOrRepo.toLowerCase();
  if (lower.includes("/")) {
    return lower.split("/").pop()?.replace(/[^a-z0-9]/g, "") ?? "";
  }
  return lower.split(".")[0]?.replace(/[^a-z0-9]/g, "") ?? "";
}

/**
 * Builds a unified 3-layer Asset Inventory (Websites, GitHub repositories, and
 * Supabase projects) and correlates assets that belong to the same application.
 */
export function buildCorrelatedAssetInventory({
  sites,
  connections,
  findings,
  scans,
}: {
  sites: SiteRow[];
  connections: ConnectionRow[];
  findings: FindingRow[];
  scans: ScanRow[];
}): UnifiedAssetRow[] {
  const open = findings.filter((f) => f.status === "open");
  const supabaseRefs = new Set(
    connections
      .filter((c) => c.type === "supabase" && c.projectRef)
      .map((c) => String(c.projectRef).toLowerCase()),
  );

  // Collect distinct GitHub repo resources seen in scans, findings, or site bindings.
  const githubRepoNames = new Set<string>();
  for (const s of scans) {
    if (s.platform === "github" && s.resource) githubRepoNames.add(s.resource);
  }
  for (const f of findings) {
    if (f.platform === "github" && f.resource) githubRepoNames.add(f.resource);
  }
  for (const site of sites) {
    const { githubRepo } = resolveSiteLinkedAssets(site, connections);
    if (githubRepo) githubRepoNames.add(githubRepo);
  }

  const assets: UnifiedAssetRow[] = [];

  for (const site of sites) {
    const siteFindings = open.filter((f) => findingBelongsToSite(f, site, connections));
    const linked = new Set<string>();
    const { githubRepo, backendConnection } = resolveSiteLinkedAssets(site, connections);

    if (githubRepo) linked.add(`GitHub: ${githubRepo}`);
    if (backendConnection) linked.add(`${formatBackendBadge(backendConnection)} (connected)`);

    // Link website -> Supabase project discovered in its live JS bundle.
    for (const f of findings) {
      if (f.site_id !== site.id) continue;
      const m = String(f.affected_resource ?? "").match(/^supabase:([a-z0-9]+):/i);
      if (m) {
        const ref = m[1].toLowerCase();
        if (backendConnection?.projectRef?.toLowerCase() === ref) continue;
        linked.add(supabaseRefs.has(ref) ? `Supabase: ${ref} (connected)` : `Supabase: ${ref}`);
      }
    }

    // Fallback: link website -> GitHub repo sharing project slug when not explicitly bound.
    if (!githubRepo) {
      const siteSlug = slugToken(site.domain);
      if (siteSlug.length >= 4) {
        for (const repo of githubRepoNames) {
          if (slugToken(repo) === siteSlug) linked.add(`GitHub: ${repo}`);
        }
      }
    }

    assets.push({
      key: `site:${site.id}`,
      kind: "website",
      name: site.domain,
      statusLabel: site.status,
      lastCheckedAt: site.last_scan_at,
      openFindings: siteFindings.length,
      linkedTo: [...linked],
    });
  }

  for (const repo of githubRepoNames) {
    const repoOpen = open.filter((f) => f.platform === "github" && f.resource === repo);
    const repoScans = scans.filter((s) => s.platform === "github" && s.resource === repo);
    const latestScan = repoScans[0] ?? null;
    const linked = new Set<string>();
    for (const site of sites) {
      const { githubRepo } = resolveSiteLinkedAssets(site, connections);
      if (githubRepo && githubRepo.toLowerCase() === repo.toLowerCase()) {
        linked.add(`Website: ${site.domain}`);
      }
    }
    if (linked.size === 0) {
      const repoSlug = slugToken(repo);
      if (repoSlug.length >= 4) {
        for (const site of sites) {
          if (slugToken(site.domain) === repoSlug) linked.add(`Website: ${site.domain}`);
        }
      }
    }
    assets.push({
      key: `github:${repo}`,
      kind: "github",
      name: repo,
      statusLabel: latestScan?.status ?? "linked",
      lastCheckedAt: latestScan?.finished_at ?? latestScan?.started_at ?? null,
      openFindings: repoOpen.length,
      linkedTo: [...linked],
    });
  }

  // Include GitHub connections that have not scanned or linked a specific repo yet.
  for (const conn of connections) {
    if (conn.type === "github" && githubRepoNames.size === 0) {
      assets.push({
        key: `gh-conn:${conn.id}`,
        kind: "github",
        name: conn.githubUsername ? `@${conn.githubUsername}` : conn.label ?? "GitHub account",
        statusLabel: conn.lastScanStatus ?? "connected",
        lastCheckedAt: conn.lastCheckedAt,
        openFindings: 0,
        linkedTo: [],
      });
    }
    if (conn.type === "supabase") {
      const provider = conn.backendProvider ?? "supabase";
      const ref = (conn.projectRef ?? "").toLowerCase();
      const sbOpen = open.filter(
        (f) =>
          f.platform === "supabase" &&
          (f.resource === ref || f.resource === `${provider}:${ref}` || f.connection_id === conn.id),
      );
      const linked = new Set<string>();
      for (const site of sites) {
        const { backendConnection } = resolveSiteLinkedAssets(site, connections);
        if (backendConnection?.id === conn.id) {
          linked.add(`Website: ${site.domain}`);
          continue;
        }
        const bundledOnSite = findings.some((f) => {
          if (f.site_id !== site.id) return false;
          const ar = String(f.affected_resource ?? "").toLowerCase();
          return (
            ar.startsWith(`supabase:${ref}:`) ||
            ar.startsWith(`firebase:firestore:${ref}:`) ||
            ar.includes(ref)
          );
        });
        if (bundledOnSite) linked.add(`Website: ${site.domain}`);
      }
      assets.push({
        key: `${provider}:${conn.id}`,
        kind: provider,
        name: conn.projectName
          ? `${conn.projectName} (${ref})`
          : ref || conn.label || `${provider} backend`,
        statusLabel: conn.lastScanStatus ?? "connected",
        lastCheckedAt: conn.lastCheckedAt,
        openFindings: sbOpen.length,
        linkedTo: [...linked],
      });
    }
  }

  return assets;
}
