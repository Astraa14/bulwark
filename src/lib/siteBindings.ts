import type { BackendProvider, ConnectionRow, FindingRow, SiteRow } from "./workspace.ts";

export type SiteBindings = {
  v: 1;
  githubConnectionId?: string | null;
  githubRepo?: string | null;
  backendConnectionId?: string | null;
};

const REPO_FULL_NAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export function normalizeRepoFullName(raw?: string | null): string | null {
  const trimmed = String(raw ?? "")
    .trim()
    .replace(/^https?:\/\/github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/^\/+|\/+$/g, "");
  if (!trimmed || !REPO_FULL_NAME_RE.test(trimmed)) return null;
  return trimmed;
}

/**
 * Reads per-website GitHub repository and Data Backend bindings stored in
 * `sites.display_name` (JSON envelope `{ v: 1, ... }`), falling back cleanly
 * when `display_name` is null or plain text.
 */
export function parseSiteBindings(
  site: Pick<SiteRow, "display_name"> | null | undefined,
): SiteBindings {
  const raw = site?.display_name?.trim();
  if (!raw || !raw.startsWith("{")) return { v: 1 };
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (parsed?.v !== 1) return { v: 1 };
    const githubRepo = normalizeRepoFullName(
      typeof parsed.githubRepo === "string" ? parsed.githubRepo : null,
    );
    const githubConnectionId =
      typeof parsed.githubConnectionId === "string" && parsed.githubConnectionId.trim()
        ? parsed.githubConnectionId.trim()
        : null;
    const backendConnectionId =
      typeof parsed.backendConnectionId === "string" && parsed.backendConnectionId.trim()
        ? parsed.backendConnectionId.trim()
        : null;
    return {
      v: 1,
      githubConnectionId: githubRepo ? githubConnectionId : null,
      githubRepo,
      backendConnectionId,
    };
  } catch {
    return { v: 1 };
  }
}

export function serializeSiteBindings(input: Omit<SiteBindings, "v">): string | null {
  const githubRepo = normalizeRepoFullName(input.githubRepo);
  const githubConnectionId =
    githubRepo && input.githubConnectionId?.trim() ? input.githubConnectionId.trim() : null;
  const backendConnectionId = input.backendConnectionId?.trim() || null;

  if (!githubRepo && !backendConnectionId) return null;

  const payload: SiteBindings = { v: 1 };
  if (githubConnectionId) payload.githubConnectionId = githubConnectionId;
  if (githubRepo) payload.githubRepo = githubRepo;
  if (backendConnectionId) payload.backendConnectionId = backendConnectionId;
  return JSON.stringify(payload);
}

export function formatBackendProviderName(provider?: BackendProvider | null): string {
  if (provider === "firebase") return "Firebase";
  if (provider === "convex") return "Convex";
  if (provider === "pocketbase") return "PocketBase";
  return "Supabase";
}

export function formatBackendBadge(conn: ConnectionRow): string {
  const providerName = formatBackendProviderName(conn.backendProvider);
  const target = conn.projectName || conn.projectRef || conn.label;
  return target ? `${providerName}: ${target}` : providerName;
}

export function resolveSiteLinkedAssets(site: SiteRow, connections: ConnectionRow[] = []) {
  const bindings = parseSiteBindings(site);
  const githubConnections = connections.filter((c) => c.type === "github");
  const backendConnections = connections.filter((c) => c.type === "supabase");

  const githubConnection = bindings.githubRepo
    ? githubConnections.find((c) => c.id === bindings.githubConnectionId) ??
      githubConnections[0] ??
      null
    : null;

  const backendConnection = bindings.backendConnectionId
    ? backendConnections.find((c) => c.id === bindings.backendConnectionId) ?? null
    : null;

  return {
    bindings,
    githubRepo: bindings.githubRepo ?? null,
    githubConnection,
    backendConnection,
    backendLabel: backendConnection ? formatBackendBadge(backendConnection) : null,
  };
}

/**
 * True when `finding` came from `site` itself OR from the GitHub repository or
 * Data Backend explicitly bound to `site`.
 */
export function findingBelongsToSite(
  finding: FindingRow,
  site: SiteRow,
  connections: ConnectionRow[] = [],
): boolean {
  if (finding.site_id === site.id) return true;
  const { githubRepo, backendConnection, bindings } = resolveSiteLinkedAssets(site, connections);

  if (githubRepo && finding.platform === "github") {
    if (String(finding.resource ?? "").toLowerCase() === githubRepo.toLowerCase()) {
      return true;
    }
  }

  if (bindings.backendConnectionId && finding.platform === "supabase") {
    if (finding.connection_id && finding.connection_id === bindings.backendConnectionId) {
      return true;
    }
    if (backendConnection?.projectRef) {
      const ref = backendConnection.projectRef.toLowerCase();
      const provider = backendConnection.backendProvider ?? "supabase";
      const res = String(finding.resource ?? "").toLowerCase();
      if (res === ref || res === `${provider}:${ref}`) {
        return true;
      }
    }
  }

  return false;
}
