import { useCallback, useEffect, useState } from "react";
import { apiDelete, apiFetch, apiGet, apiPost, apiPut } from "./api";
import {
  resolveSiteLinkedAssets,
  serializeSiteBindings,
  type SiteBindings,
} from "./siteBindings";
import { supabase } from "./supabase";

export type SiteStatus = "pending" | "verified" | "paused";
export type SiteStack =
  | "nextjs-vercel"
  | "vite-render"
  | "cloudflare"
  | "nginx"
  | "express"
  | "supabase"
  | "other";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "open" | "acknowledged" | "resolved" | "ignored";

export type SiteRow = {
  id: string;
  user_id: string;
  domain: string;
  display_name: string | null;
  status: SiteStatus;
  verify_token: string;
  scan_interval_minutes: number;
  autonomy: "suggest" | "auto_fix";
  stack?: SiteStack | null;
  last_scan_at: string | null;
  next_scan_at: string;
  page_sample?: string | null;
  page_sample_at?: string | null;
  created_at: string;
};

export type FindingRow = {
  id: string;
  /** Null for platform findings that belong to a repository or project. */
  site_id: string | null;
  scan_id: string;
  check_key: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  detail: string | null;
  evidence: string | null;
  url: string | null;
  /** Which platform produced this finding, when it is not a website finding. */
  platform?: "github" | "supabase" | null;
  connection_id?: string | null;
  resource?: string | null;
  commit_sha?: string | null;
  ref?: string | null;
  /** Scanner confidence in the observation: high, medium, or low. */
  confidence?: "high" | "medium" | "low" | null;
  /** What this observation does not prove, so it is not over-read. */
  what_it_does_not_prove?: string | null;
  /** Concrete, safe step to remediate the observation. */
  remediation?: string | null;
  affected_resource?: string | null;
  ignored_until?: string | null;
  triage_note?: string | null;
  explanation: string | null;
  explanation_model: string | null;
  explained_at: string | null;
  first_seen_at: string;
  last_seen_at: string;
};

export type ScanStatus = "running" | "completed" | "partial" | "failed";

/** A check-level result recorded by the scanner. */
export type ScanCheckResult = {
  key: string;
  label: string;
  /** `passed`, `finding`, `not_checked`, or `error` for new scans. */
  status: string;
  /** A check can explicitly report that it did not finish. */
  complete?: boolean | null;
  /** A safe, user-facing reason when the check could not run. */
  error?: string | null;
};

export type ScanCoverage = {
  filesScanned?: number;
  filesRead?: number;
  totalFiles?: number;
  skippedByCap?: number;
  skippedNonText?: number;
  skippedLarge?: number;
  skippedUnreadable?: number;
  treeTruncated?: boolean;
  scanTruncated?: boolean;
  scannedPercent?: number;
  tablesInspected?: number;
  storageBucketsVisible?: number;
  storageChecked?: boolean;
  rlsChecked?: boolean;
  policyAnalysis?: string;
  notes?: string[];
  [key: string]: unknown;
};

export type ScanRow = {
  id: string;
  site_id: string | null;
  platform?: "github" | "supabase" | null;
  resource?: string | null;
  coverage?: ScanCoverage | null;
  started_at: string;
  finished_at: string | null;
  status: ScanStatus;
  http_status: number | null;
  response_ms: number | null;
  checks_total: number;
  checks_passed: number;
  /** Number of checks that ended with an execution error. */
  checks_errored?: number | null;
  /** Number of checks intentionally skipped or not run. */
  checks_skipped?: number | null;
  /** Per-check outcomes for scans created after outcome tracking was enabled. */
  check_results?: ScanCheckResult[] | null;
  error: string | null;
};

export type Settings = {
  scanIntervalMinutes: number;
  autonomy: "suggest" | "auto_fix";
  slackWebhookUrl: string | null;
  slackMinSeverity: Severity;
  alertsEnabled: boolean;
  discordWebhookUrl: string | null;
  discordAlertsEnabled: boolean;
  emailAlertsEnabled: boolean;
  alertEmail: string | null;
  weeklyDigestEnabled: boolean;
  lastDigestSentAt: string | null;
  emailConfigured: boolean;
};

export type AlertDeliveryRow = {
  id: string;
  channel: "slack" | "discord" | "email";
  kind: "finding" | "digest";
  targetLabel: string;
  findingCount: number;
  status: "queued" | "sending" | "sent" | "failed";
  attempts: number;
  lastError: string | null;
  createdAt: string;
  sentAt: string | null;
};

export type GitHubRepoSchedule = {
  id: string;
  owner: string;
  repo: string;
  fullName: string;
  lastScannedCommit?: string | null;
  lastScannedAt?: string | null;
  autoScanEnabled: boolean;
  scanIntervalMinutes: number;
  nextScanAt: string | null;
};

export type CopilotBriefItem = {
  id: string;
  title: string;
  severity: Severity;
  target: string;
  checkKey: string;
  remediation: string;
};

export type CopilotBriefResult = {
  ok: boolean;
  brief: string;
  topItems: CopilotBriefItem[];
  model: string | null;
  generatedBy: "ai" | "deterministic";
};

export type RecheckResult = {
  ok: boolean;
  resolved: boolean;
  status: FindingStatus;
  scanStatus: ScanStatus;
  scanId: string | null;
  error: string | null;
};

export type ConnectionType = "github" | "supabase";
export type BackendProvider = "supabase" | "firebase" | "convex" | "pocketbase";

export type ConnectionRow = {
  id: string;
  type: ConnectionType;
  backendProvider?: BackendProvider;
  label: string | null;
  preview: string;
  lastCheckedAt: string | null;
  createdAt: string;
  lastScannedCommit?: string | null;
  lastScanStatus?: ScanStatus | null;
  lastScanError?: string | null;
  lastScanCoverage?: ScanCoverage | null;
  githubUsername?: string | null;
  projectRef?: string | null;
  projectName?: string | null;
  autoScanEnabled?: boolean;
  scanIntervalMinutes?: number;
  nextScanAt?: string | null;
};

export type ScanConnectionResult = {
  ok: boolean;
  scanId: string;
  duplicate?: boolean;
  status: ScanStatus;
  /** Number of findings observed in this scan. */
  findings: number;
  /** Findings the persistence layer created for the first time. */
  newFindings: number;
  /** Previously resolved findings this scan confirmed again. */
  reopenedFindings: number;
  coverage: ScanCoverage | null;
  error: string | null;
};

export type ApiKeyRow = {
  id: string;
  provider: "openai" | "anthropic" | "gemini";
  providerLabel: string;
  label: string | null;
  model: string | null;
  preview: string;
  monthlyLimitUsd: number;
  lastUsedAt: string | null;
  createdAt: string;
};

export function normalizeDomain(input: string) {
  return input
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .toLowerCase();
}

export function relTime(iso: string | null) {
  if (!iso) return "never";
  const diff = Date.now() - new Date(iso).getTime();
  const s = Math.round(diff / 1000);
  if (s < 60) return `${Math.max(s, 0)}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

export function shortDate(iso: string | null) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Sites included in the free plan. */
export const PLAN_SITE_LIMIT = 5;

export async function createSite(
  domain: string,
  bindings?: Omit<SiteBindings, "v">,
): Promise<SiteRow> {
  if (!supabase) throw new Error("Supabase is not configured.");
  const clean = normalizeDomain(domain);
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean)) throw new Error("Enter a valid domain, e.g. example.com");

  const { data: userData } = await supabase.auth.getUser();
  if (!userData.user) throw new Error("You are signed out.");

  const { count } = await supabase
    .from("sites")
    .select("id", { count: "exact", head: true })
    .eq("user_id", userData.user.id);

  if ((count ?? 0) >= PLAN_SITE_LIMIT) {
    throw new Error(
      `The free plan covers ${PLAN_SITE_LIMIT} sites. Delete one before adding another.`,
    );
  }

  const displayName = bindings ? serializeSiteBindings(bindings) : null;
  const { data, error } = await supabase
    .from("sites")
    .insert({ user_id: userData.user.id, domain: clean, display_name: displayName })
    .select("*")
    .single();

  if (error) {
    if (error.code === "23505") throw new Error("That site is already in your workspace.");
    throw new Error(error.message);
  }
  return data as SiteRow;
}

export async function saveSiteBindings(siteId: string, bindings: Omit<SiteBindings, "v">) {
  if (!supabase) throw new Error("Supabase is not configured.");
  const displayName = serializeSiteBindings(bindings);
  const { error } = await supabase
    .from("sites")
    .update({ display_name: displayName })
    .eq("id", siteId);
  if (error) throw new Error(error.message);
}

export function verifySite(siteId: string) {
  return apiPost<{ ok: boolean; method: string }>("/api/verify", { siteId });
}

export type DiscoveredSubdomain = {
  hostname: string;
  source: "ct_log" | "common_prefix";
  riskyEnvironment: boolean;
  cnameTarget: string | null;
  aRecords: string[];
};

export type SubdomainDiscoveryResult = {
  ok: boolean;
  registrableDomain: string;
  ctQueried: boolean;
  ctError: string | null;
  candidatesChecked: number;
  subdomains: DiscoveredSubdomain[];
};

export function scanSiteNow(siteId: string) {
  return apiPost<{ ok: boolean; findings: number; newFindings: number; scanId: string }>("/api/scan", {
    siteId,
  });
}

export function discoverSubdomains(siteId: string) {
  return apiPost<SubdomainDiscoveryResult>("/api/sites/discover-subdomains", { siteId });
}

export function acceptBaseline(siteId: string) {
  return apiPost<{ ok: boolean }>("/api/site/baseline", { siteId });
}

export function setSiteStatus(siteId: string, action: "pause" | "resume") {
  return apiPost<{ ok: boolean; status: SiteStatus }>("/api/site/status", { siteId, action });
}

export async function deleteSite(siteId: string) {
  if (!supabase) throw new Error("Supabase is not configured.");
  const { error } = await supabase.from("sites").delete().eq("id", siteId);
  if (error) throw new Error(error.message);
}

export async function setSiteInterval(siteId: string, minutes: number) {
  if (!supabase) throw new Error("Supabase is not configured.");
  const { error } = await supabase
    .from("sites")
    .update({ scan_interval_minutes: minutes })
    .eq("id", siteId);
  if (error) throw new Error(error.message);
}

export async function setSiteStack(siteId: string, stack: SiteStack | null) {
  if (!supabase) throw new Error("Supabase is not configured.");
  const { error } = await supabase.from("sites").update({ stack }).eq("id", siteId);
  if (error) throw new Error(error.message);
}

export async function setFindingStatus(findingId: string, status: FindingStatus) {
  if (!supabase) throw new Error("Supabase is not configured.");
  const patch: Record<string, unknown> = { status };
  if (status !== "ignored") patch.ignored_until = null;
  const { error } = await supabase.from("findings").update(patch).eq("id", findingId);
  if (error) throw new Error(error.message);
}

export function triageFinding(
  findingId: string,
  input: {
    status?: FindingStatus;
    snoozeDays?: number | null;
    ignoredUntil?: null;
    triageNote?: string | null;
  },
) {
  return apiPost<{ ok: boolean; finding: FindingRow }>(
    `/api/findings/${encodeURIComponent(findingId)}/triage`,
    input,
  );
}

export function recheckFinding(findingId: string) {
  return apiPost<RecheckResult>(`/api/findings/${encodeURIComponent(findingId)}/recheck`, {});
}

/** Permanently deletes the workspace (sites, scans, findings, connections, keys) and the account. */
export function deleteAccount() {
  return apiFetch<{ ok: boolean }>("/api/account", { method: "DELETE", body: { confirm: "DELETE" } });
}

export function listAlertDeliveries() {
  return apiGet<{ deliveries: AlertDeliveryRow[] }>("/api/alerts/deliveries").then(
    (res) => res.deliveries ?? [],
  );
}

export function sendTestDigest() {
  return apiPost<{ ok: boolean; channels: string[] }>("/api/alerts/digest/test", {});
}

export function getCopilotBrief(useAi = true) {
  return apiPost<CopilotBriefResult>("/api/copilot/brief", { useAi });
}

export type GitHubRepoOption = {
  full_name: string;
  owner: string;
  name: string;
  private: boolean;
};

export function listGitHubRepos(connectionId: string): Promise<GitHubRepoOption[]> {
  return apiGet<{ repos: GitHubRepoOption[] }>(
    `/api/connections/github/${encodeURIComponent(connectionId)}/repos`,
  ).then((res) => res.repos ?? []);
}

export async function scanLinkedLayers(site: SiteRow, connections: ConnectionRow[]) {
  const { githubRepo, githubConnection, backendConnection } = resolveSiteLinkedAssets(
    site,
    connections,
  );
  const tasks: Promise<unknown>[] = [];
  if (githubRepo && githubConnection) {
    const [owner, repo] = githubRepo.split("/");
    if (owner && repo) {
      tasks.push(scanConnection(githubConnection.id, "github", { owner, repo }).catch(() => null));
    }
  }
  if (backendConnection) {
    tasks.push(scanConnection(backendConnection.id, "supabase").catch(() => null));
  }
  if (tasks.length > 0) {
    await Promise.all(tasks);
  }
}

export async function scanSiteStackNow(site: SiteRow, connections: ConnectionRow[]) {
  await Promise.all([
    site.status === "verified" ? scanSiteNow(site.id) : Promise.resolve(null),
    scanLinkedLayers(site, connections),
  ]);
}

export function listGitHubSchedules(connectionId: string) {
  return apiGet<{ schedules: GitHubRepoSchedule[] }>(
    `/api/connections/github/${encodeURIComponent(connectionId)}/schedules`,
  ).then((res) => res.schedules ?? []);
}

export function updateGitHubSchedule(
  connectionId: string,
  input: { owner: string; repo: string; autoScanEnabled: boolean; scanIntervalMinutes: number },
) {
  return apiPut<{ ok: boolean; schedule: GitHubRepoSchedule }>(
    `/api/connections/github/${encodeURIComponent(connectionId)}/schedule`,
    input,
  ).then((res) => res.schedule);
}

export function explainFinding(findingId: string, refresh = false) {
  return apiPost<{
    explanation: string;
    model: string;
    cached: boolean;
    explainedAt: string;
  }>("/api/explain", { findingId, refresh });
}

export function useWorkspace() {
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [scanCount, setScanCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!supabase) {
      setLoading(false);
      return;
    }

    const [sitesRes, findingsRes, scansRes, countRes] = await Promise.all([
      // Explicit columns: never ship a column the UI does not need to the
      // browser just because it exists.
      supabase
        .from("sites")
        .select(
          "id,user_id,domain,display_name,status,verify_token,scan_interval_minutes,autonomy,stack,last_scan_at,next_scan_at,page_sample,page_sample_at,created_at",
        )
        .order("created_at", { ascending: true }),
      supabase
        .from("findings")
        .select("*")
        .order("last_seen_at", { ascending: false })
        .limit(400),
      supabase.from("scans").select("*").order("started_at", { ascending: false }).limit(120),
      supabase.from("scans").select("id", { count: "exact", head: true }),
    ]);

    if (sitesRes.error) setError(sitesRes.error.message);
    else setError(null);

    setSites((sitesRes.data ?? []) as SiteRow[]);
    setFindings((findingsRes.data ?? []) as FindingRow[]);
    setScans((scansRes.data ?? []) as ScanRow[]);
    setScanCount(countRes.count ?? 0);
    setLoading(false);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { sites, findings, scans, scanCount, loading, error, refresh };
}

export function useSettings() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!supabase) {
      setLoading(false);
      return;
    }
    try {
      const res = await apiGet<{ settings: Settings }>("/api/settings");
      setSettings(res.settings);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const save = useCallback(async (patch: Partial<Settings>) => {
    const res = await apiPut<{ settings: Settings }>("/api/settings", patch);
    setSettings(res.settings);
    return res.settings;
  }, []);

  return { settings, loading, error, save, reload: load };
}

export function useApiKeys() {
  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!supabase) {
      setLoading(false);
      return;
    }
    try {
      const res = await apiGet<{ keys: ApiKeyRow[] }>("/api/keys");
      setKeys(res.keys);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const add = useCallback(
    async (input: { provider: string; key: string; label?: string; model?: string }) => {
      const res = await apiPost<{ key: ApiKeyRow }>("/api/keys", input);
      await load();
      return res.key;
    },
    [load],
  );

  const remove = useCallback(
    async (id: string) => {
      await apiDelete(`/api/keys/${id}`);
      await load();
    },
    [load],
  );

  return { keys, loading, error, add, remove, reload: load };
}

// ---------------------------------------------------------------------------
// Connection API (GitHub / Supabase)
// ---------------------------------------------------------------------------

export async function listConnections(): Promise<ConnectionRow[]> {
  const res = await apiGet<{ connections: ConnectionRow[] }>("/api/connections/github");
  const supabaseRes = await apiGet<{ connections: ConnectionRow[] }>("/api/connections/supabase");
  return [...(res.connections ?? []), ...(supabaseRes.connections ?? [])];
}

export async function addConnection(input: {
  type: ConnectionType;
  backendProvider?: BackendProvider;
  label?: string;
  githubUsername?: string;
  token?: string;
  projectRef?: string;
  projectName?: string;
  projectUrl?: string;
  apiKey?: string;
}) {
  const body: Record<string, unknown> = { label: input.label ?? null };
  if (input.type === "github") {
    body.githubUsername = input.githubUsername ?? "";
    body.token = input.token ?? "";
  } else {
    body.backendProvider = input.backendProvider ?? "supabase";
    body.projectRef = input.projectRef ?? "";
    body.projectName = input.projectName ?? null;
    if (input.projectUrl) body.projectUrl = input.projectUrl;
    body.apiKey = input.apiKey ?? "";
  }
  const res = await apiPost<{ connection: ConnectionRow }>(
    `/api/connections/${input.type}_connections`,
    body,
  );
  return res.connection;
}

export async function removeConnection(id: string, type: ConnectionType) {
  await apiDelete(`/api/connections/${type}_connections/${id}`);
}

export async function scanConnection(
  id: string,
  type: ConnectionType,
  repo?: { owner: string; repo: string },
): Promise<ScanConnectionResult> {
  if (type === "github") {
    if (!repo) throw new Error("Repository owner and name are required.");
    return apiPost<ScanConnectionResult>(`/api/connections/github/${id}/scan`, repo);
  }
  return apiPost<ScanConnectionResult>(`/api/connections/supabase/${id}/scan`, {});
}

export async function listPlatformFindings(): Promise<FindingRow[]> {
  const res = await apiGet<{ findings: FindingRow[] }>("/api/findings/platform");
  return res.findings;
}

export async function setWebhookSecret(id: string, secret: string) {
  await apiPost(`/api/connections/github/${id}/webhook-secret`, { secret });
}

export async function updateSupabaseSchedule(
  id: string,
  input: { autoScanEnabled?: boolean; scanIntervalMinutes?: number },
): Promise<ConnectionRow> {
  const res = await apiPut<{ connection: ConnectionRow }>(
    `/api/connections/supabase/${id}/schedule`,
    input,
  );
  return res.connection;
}

export function useConnections() {
  const [connections, setConnections] = useState<ConnectionRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await listConnections();
      setConnections(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const add = useCallback(async (input: Parameters<typeof addConnection>[0]) => {
    const conn = await addConnection(input);
    void load();
    return conn;
  }, [load]);

  const remove = useCallback(async (id: string, type: ConnectionType) => {
    await removeConnection(id, type);
    void load();
  }, [load]);

  const scan = useCallback(
    async (id: string, type: ConnectionType, repo?: { owner: string; repo: string }) => {
      return scanConnection(id, type, repo);
    },
    [],
  );

  const updateSchedule = useCallback(
    async (id: string, input: { autoScanEnabled?: boolean; scanIntervalMinutes?: number }) => {
      const updated = await updateSupabaseSchedule(id, input);
      setConnections((prev) => prev.map((c) => (c.id === id ? updated : c)));
      return updated;
    },
    [],
  );

  return { connections, loading, error, add, remove, scan, updateSchedule, reload: load };
}
