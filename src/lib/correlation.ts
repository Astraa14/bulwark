import { findingBelongsToSite } from "./siteBindings.ts";
import type { BackendProvider, ConnectionRow, FindingRow, SiteRow } from "./workspace.ts";

export type CorrelatedFinding = {
  finding: FindingRow;
  layerLabel: string;
  targetLabel: string;
  relationship: string;
};

export type DiscoveredBackendHint = {
  provider: BackendProvider;
  projectRef: string;
  fromDomain: string;
};

function layerOf(finding: FindingRow, connections: ConnectionRow[]): string {
  if (!finding.platform) return "Live Website";
  if (finding.platform === "github") return "GitHub Repo";
  const conn = connections.find((c) => c.id === finding.connection_id);
  const provider = conn?.backendProvider ?? parseProviderPrefix(finding.resource);
  if (provider === "firebase") return "Firebase Backend";
  if (provider === "convex") return "Convex Backend";
  if (provider === "pocketbase") return "PocketBase Backend";
  return "Supabase Backend";
}

function parseProviderPrefix(resource?: string | null): BackendProvider {
  const raw = String(resource ?? "").toLowerCase();
  if (raw.startsWith("firebase:")) return "firebase";
  if (raw.startsWith("convex:")) return "convex";
  if (raw.startsWith("pocketbase:")) return "pocketbase";
  return "supabase";
}

function targetOf(finding: FindingRow, sites: SiteRow[]): string {
  if (finding.site_id) {
    return sites.find((s) => s.id === finding.site_id)?.domain ?? "Website";
  }
  return String(finding.resource ?? "Platform").replace(/^(?:firebase|convex|pocketbase):/i, "");
}

function extractTableToken(finding: FindingRow): string | null {
  const res = String(finding.affected_resource ?? "").toLowerCase();
  const migrationMatch = res.match(/^migration_table:([a-z0-9_]+)$/);
  if (migrationMatch) return migrationMatch[1];
  const sbTableMatch = res.match(/^(?:table|anon_table):([a-z0-9_]+)$/);
  if (sbTableMatch) return sbTableMatch[1];
  const siteSbMatch = res.match(/^supabase:[a-z0-9]+:([a-z0-9_]+)$/);
  if (siteSbMatch) return siteSbMatch[1];
  const fbMatch = res.match(/^(?:firebase:firestore|firestore):[a-z0-9-]+:([a-z0-9_]+)$/);
  if (fbMatch) return fbMatch[1];
  return null;
}

function isFirebaseRuleOrDbFinding(key: string): boolean {
  return (
    key === "firestore_open_rules" ||
    key === "site_firebase_open_db" ||
    key === "firebase_firestore_open_collection" ||
    key === "firebase_rtdb_open_read" ||
    key === "firebase_storage_public_bucket"
  );
}

function extractSecretFamily(key: string): string | null {
  if (key.startsWith("history_secret_")) return key.slice("history_secret_".length);
  if (key.startsWith("secret_")) return key.slice("secret_".length);
  return null;
}

function isCorsWildcardFinding(key: string): boolean {
  return (
    key === "cors_wildcard_credentials" ||
    key === "cors_reflects_origin" ||
    key === "vercel_wildcard_cors_credentials" ||
    key === "netlify_wildcard_cors_credentials" ||
    key === "convex_http_cors_permissive"
  );
}

/**
 * Connects companion findings across Live Website, Code Repository, and Data
 * Backend so builders see how a code/rule misconfiguration manifests in live
 * production — and fix all layers together.
 */
export function findCorrelatedFindings(
  current: FindingRow,
  allFindings: FindingRow[],
  sites: SiteRow[],
  connections: ConnectionRow[] = [],
): CorrelatedFinding[] {
  const out: CorrelatedFinding[] = [];
  const currentSource = current.platform ?? "website";
  const currentTable = extractTableToken(current);
  const currentSecret = extractSecretFamily(current.check_key);
  const currentSites = sites.filter((s) => findingBelongsToSite(current, s, connections));

  for (const candidate of allFindings) {
    if (candidate.id === current.id || candidate.status === "resolved") continue;
    const candidateSource = candidate.platform ?? "website";
    // Cross-layer correlation links findings from DIFFERENT layers (or history vs live).
    const sameLayer =
      currentSource === candidateSource &&
      current.check_key.startsWith("history_") === candidate.check_key.startsWith("history_");
    if (sameLayer) continue;

    const candidateSites = sites.filter((s) => findingBelongsToSite(candidate, s, connections));
    const sharedSite = currentSites.find((s) => candidateSites.some((cs) => cs.id === s.id));
    // When both findings belong to explicitly bound websites, do not cross-link unrelated apps.
    if (currentSites.length > 0 && candidateSites.length > 0 && !sharedSite) continue;

    let relationship: string | null = null;

    if (currentTable && extractTableToken(candidate) === currentTable) {
      relationship = `Table/collection "${currentTable}" exposed across ${layerOf(candidate, connections)}`;
    } else if (
      isFirebaseRuleOrDbFinding(current.check_key) &&
      isFirebaseRuleOrDbFinding(candidate.check_key)
    ) {
      relationship = "Open Firebase security rules confirmed across layers";
    } else if (currentSecret && extractSecretFamily(candidate.check_key) === currentSecret) {
      relationship = `Same ${currentSecret.replace(/_/g, " ")} credential family detected across layers`;
    } else if (
      (current.check_key === "client_exposed_secret_env" && candidate.check_key.startsWith("secret_")) ||
      (candidate.check_key === "client_exposed_secret_env" && current.check_key.startsWith("secret_"))
    ) {
      relationship = "Client-exposed env variable paired with leaked bundle secret";
    } else if (
      isCorsWildcardFinding(current.check_key) &&
      isCorsWildcardFinding(candidate.check_key)
    ) {
      relationship = "Permissive credentialed CORS observed in both config and live HTTP headers";
    } else if (
      current.check_key === "compromised_script_source" &&
      candidate.check_key === "compromised_script_source"
    ) {
      relationship = "Compromised `<script>` tag present in both repository markup and live HTML";
    } else if (
      (current.check_key === "convex_unauthenticated_mutation" &&
        candidate.check_key === "convex_http_cors_permissive") ||
      (candidate.check_key === "convex_unauthenticated_mutation" &&
        current.check_key === "convex_http_cors_permissive")
    ) {
      relationship = "Convex code and live deployment exposure";
    }

    if (relationship) {
      out.push({
        finding: candidate,
        layerLabel: layerOf(candidate, connections),
        targetLabel: targetOf(candidate, sites),
        relationship: sharedSite ? `${relationship} (${sharedSite.domain})` : relationship,
      });
    }
  }

  return out.slice(0, 6);
}

/**
 * Surfaces Supabase or Firebase projects discovered inside live website JS
 * bundles that the user has not yet connected as a monitored Data Backend.
 */
export function detectUnconnectedBackends(
  findings: FindingRow[],
  sites: SiteRow[],
  connections: ConnectionRow[],
): DiscoveredBackendHint[] {
  const connectedKeys = new Set(
    connections
      .filter((c) => c.type === "supabase" && c.projectRef)
      .map((c) => `${c.backendProvider ?? "supabase"}:${String(c.projectRef).toLowerCase()}`),
  );

  const hints = new Map<string, DiscoveredBackendHint>();
  for (const f of findings) {
    if (!f.site_id) continue;
    const domain = sites.find((s) => s.id === f.site_id)?.domain ?? "your site";
    const res = String(f.affected_resource ?? "");

    const sbMatch = res.match(/^supabase:([a-z0-9]{10,32}):/i);
    if (sbMatch) {
      const projectRef = sbMatch[1].toLowerCase();
      const key = `supabase:${projectRef}`;
      if (!connectedKeys.has(key) && !hints.has(key)) {
        hints.set(key, { provider: "supabase", projectRef, fromDomain: domain });
      }
    }

    const fbMatch = res.match(/^firebase:firestore:([a-z0-9-]{6,36}):/i);
    if (fbMatch) {
      const projectRef = fbMatch[1].toLowerCase();
      const key = `firebase:${projectRef}`;
      if (!connectedKeys.has(key) && !hints.has(key)) {
        hints.set(key, { provider: "firebase", projectRef, fromDomain: domain });
      }
    }
  }

  return [...hints.values()];
}
