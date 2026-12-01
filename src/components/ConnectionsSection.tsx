import { useEffect, useState, type FormEvent } from "react";
import { apiGet, apiUrl } from "@/lib/api";
import {
  GITHUB_INTERVAL_OPTIONS,
  SUPABASE_INTERVAL_OPTIONS,
  githubIntervalLabel,
} from "@/lib/scanOutcomes";
import { resolveSiteLinkedAssets } from "@/lib/siteBindings";
import {
  listGitHubSchedules,
  relTime,
  shortDate,
  updateGitHubSchedule,
  type addConnection,
  type BackendProvider,
  type ConnectionRow,
  type ConnectionType,
  type GitHubRepoSchedule,
  type ScanConnectionResult,
  type ScanStatus,
  type SiteRow,
} from "@/lib/workspace";
import { BrandIcon, BrandTile, connectionBrand, type BrandId } from "./BrandLogo";
import { Button, Dot } from "./Ui";

type ProviderSpec = {
  id: "github" | BackendProvider;
  label: string;
  category: string;
  summary: string;
};

const PROVIDER_CATALOG: ProviderSpec[] = [
  {
    id: "github",
    label: "GitHub",
    category: "Code & Secrets",
    summary: "Scan repositories for leaked keys, auth gaps, SQL/SSRF bugs, and lockfile CVEs.",
  },
  {
    id: "supabase",
    label: "Supabase",
    category: "Postgres & Auth",
    summary: "Check Row Level Security, anon-exposed tables, RPCs, and public Storage buckets.",
  },
  {
    id: "firebase",
    label: "Firebase",
    category: "Firestore & RTDB",
    summary: "Detect open Test Mode rules across Cloud Firestore, Realtime DB, and Storage.",
  },
  {
    id: "convex",
    label: "Convex",
    category: "Reactive Backend",
    summary: "Verify deployment reachability and audit HTTP action CORS policies.",
  },
  {
    id: "pocketbase",
    label: "PocketBase",
    category: "Collections & API",
    summary: "Confirm collection list and view API rules are not left open to the public.",
  },
];

function providerTitle(c: ConnectionRow): string {
  if (c.type === "github") return "GitHub";
  const p = c.backendProvider ?? "supabase";
  if (p === "firebase") return "Firebase";
  if (p === "convex") return "Convex";
  if (p === "pocketbase") return "PocketBase";
  return "Supabase";
}

export function ConnectionsSection({
  connections,
  sites = [],
  loading,
  error,
  onAdd,
  onRemove,
  onScan,
  onSetWebhookSecret,
  onUpdateSupabaseSchedule,
}: {
  connections: ConnectionRow[];
  sites?: SiteRow[];
  loading: boolean;
  error: string | null;
  onAdd: (input: Parameters<typeof addConnection>[0]) => Promise<void>;
  onRemove: (id: string, type: ConnectionType) => Promise<void>;
  onScan: (
    id: string,
    type: ConnectionType,
    repo?: { owner: string; repo: string },
  ) => Promise<ScanConnectionResult>;
  onSetWebhookSecret: (id: string, secret: string) => Promise<void>;
  onUpdateSupabaseSchedule: (
    id: string,
    input: { autoScanEnabled?: boolean; scanIntervalMinutes?: number },
  ) => Promise<void>;
}) {
  const [modalBrand, setModalBrand] = useState<ProviderSpec["id"] | null>(null);
  const [ghUsername, setGhUsername] = useState("");
  const [ghToken, setGhToken] = useState("");
  const [sbRef, setSbRef] = useState("");
  const [sbUrl, setSbUrl] = useState("");
  const [sbName, setSbName] = useState("");
  const [sbKey, setSbKey] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [webhookId, setWebhookId] = useState<string | null>(null);
  const [webhookSecret, setWebhookSecretState] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Inline repository drawer per GitHub connection
  const [openRepoConnId, setOpenRepoConnId] = useState<string | null>(null);
  const [repoFilter, setRepoFilter] = useState("");
  const [repos, setRepos] = useState<
    { full_name: string; owner: string; name: string; private: boolean }[]
  >([]);
  const [repoSchedules, setRepoSchedules] = useState<Record<string, GitHubRepoSchedule>>({});
  const [reposLoading, setReposLoading] = useState(false);
  const [reposError, setReposError] = useState<string | null>(null);

  const closeAddForm = () => {
    setModalBrand(null);
    setGhUsername("");
    setGhToken("");
    setSbRef("");
    setSbUrl("");
    setSbName("");
    setSbKey("");
    setLocalError(null);
  };

  useEffect(() => {
    if (!modalBrand && !webhookId) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (webhookId) {
        setWebhookId(null);
        setWebhookSecretState("");
      } else if (modalBrand) {
        closeAddForm();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [modalBrand, webhookId]);

  const submitConnection = async () => {
    if (!modalBrand) return;
    setLocalError(null);
    setNotice(null);
    setBusy("add");
    try {
      if (modalBrand === "github") {
        if (!ghUsername.trim()) throw new Error("Enter your GitHub username or organization.");
        if (!ghToken.trim()) throw new Error("Enter a read-only personal access token.");
        await onAdd({
          type: "github",
          githubUsername: ghUsername.trim(),
          token: ghToken.trim(),
        });
        setNotice("GitHub connected. Click Repositories on the card to scan a repo.");
      } else if (modalBrand === "supabase") {
        const projectRef = sbRef.trim().toLowerCase();
        if (!/^[a-z0-9]{10,32}$/.test(projectRef)) {
          throw new Error(
            "Project ref must be the 10–32 character reference from https://<ref>.supabase.co.",
          );
        }
        if (!sbKey.trim()) throw new Error("Enter the project's publishable (anon) key.");
        await onAdd({
          type: "supabase",
          backendProvider: "supabase",
          projectRef,
          projectName: sbName.trim() || undefined,
          apiKey: sbKey.trim(),
        });
        setNotice("Supabase project connected.");
      } else {
        await onAdd({
          type: "supabase",
          backendProvider: modalBrand,
          projectRef: sbRef.trim(),
          projectUrl: sbUrl.trim() || undefined,
          projectName: sbName.trim() || undefined,
          apiKey: sbKey.trim() || undefined,
        });
        const label = PROVIDER_CATALOG.find((p) => p.id === modalBrand)?.label ?? "Database";
        setNotice(`${label} connected.`);
      }
      closeAddForm();
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const removeConnection = async (id: string, type: ConnectionType, name: string) => {
    if (!window.confirm(`Disconnect ${name}? Scheduled scans using it will stop.`)) return;
    setBusy(`remove-${id}`);
    setLocalError(null);
    try {
      await onRemove(id, type);
      if (openRepoConnId === id) setOpenRepoConnId(null);
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const toggleReposDrawer = async (id: string) => {
    if (openRepoConnId === id) {
      setOpenRepoConnId(null);
      return;
    }
    setOpenRepoConnId(id);
    setRepoFilter("");
    setRepos([]);
    setRepoSchedules({});
    setReposError(null);
    setReposLoading(true);
    try {
      const [data, schedules] = await Promise.all([
        apiGet<{
          repos: { full_name: string; owner: string; name: string; private: boolean }[];
        }>(`/api/connections/github/${id}/repos`),
        listGitHubSchedules(id).catch(() => []),
      ]);
      setRepos(data.repos ?? []);
      const map: Record<string, GitHubRepoSchedule> = {};
      for (const s of schedules) map[s.fullName] = s;
      setRepoSchedules(map);
    } catch (err) {
      setReposError((err as Error).message);
    } finally {
      setReposLoading(false);
    }
  };

  const changeRepoSchedule = async (
    connectionId: string,
    owner: string,
    repo: string,
    rawValue: string,
  ) => {
    const key = `${owner}/${repo}`;
    const autoScanEnabled = rawValue !== "off";
    const scanIntervalMinutes =
      rawValue === "off"
        ? (repoSchedules[key]?.scanIntervalMinutes ?? 1440)
        : Number(rawValue);

    setBusy(`gh-schedule-${key}`);
    setLocalError(null);
    setNotice(null);
    try {
      const updated = await updateGitHubSchedule(connectionId, {
        owner,
        repo,
        autoScanEnabled,
        scanIntervalMinutes,
      });
      setRepoSchedules((prev) => ({ ...prev, [key]: updated }));
      setNotice(
        autoScanEnabled
          ? `Auto-scan set to ${githubIntervalLabel(scanIntervalMinutes).toLowerCase()} for ${key}.`
          : `Paused auto-scan for ${key}.`,
      );
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const runScan = async (
    id: string,
    type: ConnectionType,
    repo?: { owner: string; repo: string },
  ) => {
    const busyKey = repo ? `scan-${id}-${repo.owner}/${repo.repo}` : `scan-${id}`;
    setBusy(busyKey);
    setLocalError(null);
    setNotice(null);
    try {
      const result = await onScan(id, type, repo);
      const parts = [
        `${result.findings} finding${result.findings === 1 ? "" : "s"} observed`,
      ];
      if (result.newFindings) parts.push(`${result.newFindings} new`);
      if (result.reopenedFindings) parts.push(`${result.reopenedFindings} reopened`);
      if (result.status !== "completed") parts.push(`status: ${result.status}`);
      if (result.error) parts.push(result.error);
      setNotice(`Scan finished — ${parts.join(" · ")}`);
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const saveWebhookSecret = async (id: string, secret: string) => {
    setBusy(`webhook-${id}`);
    setLocalError(null);
    setNotice(null);
    try {
      await onSetWebhookSecret(id, secret.trim());
      setWebhookId(null);
      setWebhookSecretState("");
      setNotice("Webhook secret saved.");
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 1500);
    } catch {
      setLocalError("Copy failed. Select the text and copy manually.");
    }
  };

  const changeBackendSchedule = async (id: string, rawValue: string, currentInterval = 360) => {
    setBusy(`schedule-${id}`);
    setLocalError(null);
    setNotice(null);
    try {
      if (rawValue === "off") {
        await onUpdateSupabaseSchedule(id, {
          autoScanEnabled: false,
          scanIntervalMinutes: currentInterval,
        });
        setNotice("Automatic scans paused.");
      } else {
        await onUpdateSupabaseSchedule(id, {
          autoScanEnabled: true,
          scanIntervalMinutes: Number(rawValue),
        });
        setNotice("Scan schedule updated.");
      }
    } catch (err) {
      setLocalError((err as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const coverageSummary = (connection: ConnectionRow) => {
    const coverage = connection.lastScanCoverage;
    if (!coverage) return null;
    const parts: string[] = [];
    if (connection.type === "github") {
      parts.push(`${coverage.filesRead ?? coverage.filesScanned ?? 0} files scanned`);
      if (typeof coverage.historyCommitsScanned === "number" && coverage.historyCommitsScanned > 0) {
        parts.push(`${coverage.historyCommitsScanned} recent commits checked`);
      }
    } else if ((connection.backendProvider ?? "supabase") !== "supabase") {
      if (typeof coverage.tablesInspected === "number") {
        parts.push(`${coverage.tablesInspected} collections probed`);
      }
      if (Array.isArray(coverage.notes) && coverage.notes[0]) {
        parts.push(String(coverage.notes[0]));
      }
    } else {
      parts.push(`${coverage.tablesInspected ?? 0} tables inspected`);
      if (typeof coverage.anonReadableTables === "number" && coverage.anonReadableTables > 0) {
        parts.push(`${coverage.anonReadableTables} anon-readable table(s)`);
      }
      if (coverage.storageChecked) parts.push("Storage checked");
    }
    return parts.join(" · ");
  };

  const scanTone = (status?: ScanStatus | null) =>
    status === "failed" ? "critical" : status === "partial" ? "medium" : "healthy";

  const countByBrand = (brandId: ProviderSpec["id"]) =>
    connections.filter((c) => connectionBrand(c) === brandId).length;

  const sitesUsingConnection = (c: ConnectionRow): string[] => {
    const matched: string[] = [];
    for (const s of sites) {
      const linked = resolveSiteLinkedAssets(s, connections);
      if (c.type === "github" && linked.githubConnection?.id === c.id && linked.githubRepo) {
        matched.push(`${s.domain} (${linked.githubRepo})`);
      } else if (c.type === "supabase" && linked.backendConnection?.id === c.id) {
        matched.push(s.domain);
      }
    }
    return matched;
  };

  const filteredRepos = repos.filter((r) =>
    r.full_name.toLowerCase().includes(repoFilter.trim().toLowerCase()),
  );

  const renderCatalogSection = (heading: string, subheading: string) => (
    <section className="conn-section">
      <div className="conn-section-head">
        <div>
          <h3>{heading}</h3>
          <p>{subheading}</p>
        </div>
      </div>
      <div className="provider-catalog-grid">
        {PROVIDER_CATALOG.map((item) => {
          const count = countByBrand(item.id);
          return (
            <div className={`card provider-card ${count > 0 ? "is-connected" : ""}`} key={item.id}>
              <div className="provider-card-top">
                <BrandTile brand={item.id} size="lg" />
                {count > 0 ? (
                  <span className="provider-status-pill connected">
                    <Dot tone="healthy" />
                    {count} connected
                  </span>
                ) : (
                  <span className="provider-status-pill">{item.category}</span>
                )}
              </div>
              <div className="provider-card-copy">
                <strong>{item.label}</strong>
                <p>{item.summary}</p>
              </div>
              <Button
                dark={count === 0 && item.id === "github"}
                onClick={() => {
                  setLocalError(null);
                  setModalBrand(item.id);
                }}
                disabled={busy !== null}
              >
                {count > 0 ? `+ Add ${item.label}` : `Connect ${item.label}`}
              </Button>
            </div>
          );
        })}
      </div>
    </section>
  );

  const activeModalSpec = PROVIDER_CATALOG.find((p) => p.id === modalBrand) ?? null;

  return (
    <div className="connections-layout">
      {(error || localError) && <p className="modal-error">{localError ?? error}</p>}
      {notice && (
        <p className="save-note" role="status" aria-live="polite">
          {notice}
        </p>
      )}

      {loading ? (
        <div className="card conn-loading">Loading platform connections…</div>
      ) : connections.length === 0 ? (
        renderCatalogSection(
          "Connect your code & database platforms",
          "100% read-only access. Connect platforms here or attach them directly when adding a website.",
        )
      ) : (
        <>
          <section className="conn-section">
            <div className="conn-section-head">
              <div>
                <h3>Connected platforms ({connections.length})</h3>
                <p>
                  Manage repositories, run on-demand checks, or adjust automatic scan schedules.
                </p>
              </div>
            </div>

            <div className="conn-cards-stack">
              {connections.map((c) => {
                const brand = connectionBrand(c);
                const kindTitle = providerTitle(c);
                const subject =
                  c.label ||
                  (c.type === "github"
                    ? `@${c.githubUsername ?? "github"}`
                    : c.projectName || c.projectRef) ||
                  kindTitle;
                const coverage = coverageSummary(c);
                const linkedSites = sitesUsingConnection(c);
                const isReposOpen = openRepoConnId === c.id;
                const scheduleValue =
                  c.autoScanEnabled === false ? "off" : String(c.scanIntervalMinutes ?? 360);

                return (
                  <div className="card conn-card" key={c.id}>
                    <div className="conn-card-main">
                      <div className="conn-card-identity">
                        <BrandTile brand={brand} size="md" />
                        <div className="conn-card-titles">
                          <div className="conn-card-title-row">
                            <strong>{subject}</strong>
                            <span className="conn-kind-badge">{kindTitle}</span>
                            <span className="conn-state-pill">
                              <Dot tone={scanTone(c.lastScanStatus)} />
                              {c.lastScanStatus
                                ? `${c.lastScanStatus[0].toUpperCase()}${c.lastScanStatus.slice(1)}`
                                : "Connected"}
                            </span>
                          </div>
                          <div className="conn-card-meta">
                            <code>{c.preview}</code>
                            <span>·</span>
                            <span>
                              {c.lastCheckedAt
                                ? `Scanned ${relTime(c.lastCheckedAt)}`
                                : "Not scanned yet"}
                            </span>
                            {linkedSites.length > 0 && (
                              <>
                                <span>·</span>
                                <span className="conn-linked-sites">
                                  Used by {linkedSites.join(", ")}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                      </div>

                      <div className="conn-card-controls">
                        {c.type === "github" ? (
                          <>
                            <Button
                              dark={!isReposOpen}
                              onClick={() => void toggleReposDrawer(c.id)}
                              disabled={busy !== null}
                            >
                              {isReposOpen ? "Hide repos" : "Repositories"}
                            </Button>
                            <Button
                              onClick={() => {
                                setWebhookId(c.id);
                                setWebhookSecretState("");
                              }}
                              disabled={busy !== null}
                            >
                              Webhook
                            </Button>
                          </>
                        ) : (
                          <>
                            <select
                              className="status-select schedule-select"
                              aria-label={`Automatic scan schedule for ${subject}`}
                              value={scheduleValue}
                              disabled={busy !== null}
                              onChange={(e) =>
                                void changeBackendSchedule(
                                  c.id,
                                  e.target.value,
                                  c.scanIntervalMinutes ?? 360,
                                )
                              }
                            >
                              <option value="off">Auto-scan: Off</option>
                              {SUPABASE_INTERVAL_OPTIONS.map((opt) => (
                                <option value={String(opt.value)} key={opt.value}>
                                  {opt.label}
                                </option>
                              ))}
                            </select>
                            <Button
                              dark
                              onClick={() => void runScan(c.id, "supabase")}
                              disabled={busy !== null}
                            >
                              {busy === `scan-${c.id}` ? "Scanning…" : "Scan now"}
                            </Button>
                          </>
                        )}
                        <button
                          type="button"
                          className="conn-remove-btn"
                          onClick={() => void removeConnection(c.id, c.type, subject)}
                          disabled={busy !== null}
                        >
                          {busy === `remove-${c.id}` ? "…" : "Disconnect"}
                        </button>
                      </div>
                    </div>

                    {(coverage || c.lastScanError) && (
                      <div className="conn-card-foot">
                        {coverage && <span>{coverage}</span>}
                        {c.lastScanError && (
                          <span className="conn-card-error">{c.lastScanError}</span>
                        )}
                      </div>
                    )}

                    {c.type === "github" && isReposOpen && (
                      <div className="conn-repo-drawer">
                        <div className="conn-repo-drawer-head">
                          <strong>Repositories visible to {subject}</strong>
                          {repos.length > 4 && (
                            <input
                              value={repoFilter}
                              onChange={(e) => setRepoFilter(e.target.value)}
                              placeholder="Filter repositories…"
                              aria-label="Filter repositories"
                            />
                          )}
                        </div>

                        {reposLoading && <p className="muted">Loading repositories…</p>}
                        {reposError && <p className="modal-error">{reposError}</p>}
                        {!reposLoading && !reposError && repos.length === 0 && (
                          <p className="muted">
                            No repositories visible to this token. Ensure it has Contents read-only
                            access.
                          </p>
                        )}

                        {!reposLoading && !reposError && filteredRepos.length > 0 && (
                          <div className="conn-repo-list">
                            {filteredRepos.map((repo) => {
                              const sched = repoSchedules[repo.full_name];
                              const schedVal =
                                sched?.autoScanEnabled === true
                                  ? String(sched.scanIntervalMinutes ?? 1440)
                                  : "off";
                              const siteUsingRepo = sites.find(
                                (s) =>
                                  resolveSiteLinkedAssets(s, connections).githubRepo?.toLowerCase() ===
                                  repo.full_name.toLowerCase(),
                              );

                              return (
                                <div className="conn-repo-row" key={repo.full_name}>
                                  <div className="conn-repo-info">
                                    <BrandIcon brand="github" size={14} />
                                    <code>{repo.full_name}</code>
                                    <span className="tag">
                                      {repo.private ? "Private" : "Public"}
                                    </span>
                                    {siteUsingRepo && (
                                      <span className="tag">
                                        Website: {siteUsingRepo.domain}
                                      </span>
                                    )}
                                    {sched?.lastScannedAt && (
                                      <small>Scanned {shortDate(sched.lastScannedAt)}</small>
                                    )}
                                  </div>

                                  <div className="conn-repo-actions">
                                    <select
                                      className="status-select schedule-select"
                                      aria-label={`Schedule for ${repo.full_name}`}
                                      value={schedVal}
                                      disabled={busy !== null}
                                      onChange={(e) =>
                                        void changeRepoSchedule(
                                          c.id,
                                          repo.owner,
                                          repo.name,
                                          e.target.value,
                                        )
                                      }
                                    >
                                      <option value="off">Auto-scan: Off</option>
                                      {GITHUB_INTERVAL_OPTIONS.map((opt) => (
                                        <option value={String(opt.value)} key={opt.value}>
                                          {opt.label}
                                        </option>
                                      ))}
                                    </select>
                                    <Button
                                      dark
                                      disabled={busy !== null}
                                      onClick={() =>
                                        void runScan(c.id, "github", {
                                          owner: repo.owner,
                                          repo: repo.name,
                                        })
                                      }
                                    >
                                      {busy === `scan-${c.id}-${repo.full_name}`
                                        ? "Scanning…"
                                        : "Scan"}
                                    </Button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          {renderCatalogSection(
            "Add another platform",
            "Connect an additional repository account or database backend.",
          )}
        </>
      )}

      {modalBrand && activeModalSpec && (
        <div className="modal-wrap">
          <button type="button" className="modal-scrim" onClick={closeAddForm} aria-label="Close" />
          <div
            className="modal card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="connect-provider-title"
          >
            <div className="modal-head">
              <div className="modal-brand-head">
                <BrandTile brand={modalBrand as BrandId} size="md" />
                <div>
                  <h2 id="connect-provider-title">Connect {activeModalSpec.label}</h2>
                  <p>{activeModalSpec.summary}</p>
                </div>
              </div>
              <button type="button" className="modal-close" onClick={closeAddForm} aria-label="Close">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z" /></svg>
              </button>
            </div>

            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                void submitConnection();
              }}
            >
              {modalBrand !== "github" && (
                <div className="provider-pills" role="tablist" aria-label="Database provider">
                  {PROVIDER_CATALOG.filter((p) => p.id !== "github").map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      className={`summary-chip provider-chip ${modalBrand === item.id ? "active" : ""}`}
                      onClick={() => {
                        setModalBrand(item.id);
                        setLocalError(null);
                      }}
                    >
                      <BrandIcon brand={item.id} size={13} />
                      {item.label}
                    </button>
                  ))}
                </div>
              )}

              {modalBrand === "github" && (
                <>
                  <div className="field-block">
                    <label htmlFor="gh-username">GitHub username or organization</label>
                    <input
                      id="gh-username"
                      autoComplete="off"
                      autoFocus
                      value={ghUsername}
                      onChange={(e) => setGhUsername(e.target.value)}
                      placeholder="octocat"
                    />
                  </div>
                  <div className="field-block">
                    <label htmlFor="gh-token">Read-only personal access token</label>
                    <input
                      id="gh-token"
                      type="password"
                      autoComplete="off"
                      value={ghToken}
                      onChange={(e) => setGhToken(e.target.value)}
                      placeholder="github_pat_…"
                    />
                    <small className="field-help">
                      Create a fine-grained token with Contents: Read-only in GitHub Settings →
                      Developer settings. Encrypted at rest.
                    </small>
                  </div>
                </>
              )}

              {modalBrand === "supabase" && (
                <>
                  <div className="field-block">
                    <label htmlFor="sb-ref">Supabase project ref</label>
                    <input
                      id="sb-ref"
                      autoComplete="off"
                      autoFocus
                      value={sbRef}
                      onChange={(e) => setSbRef(e.target.value)}
                      placeholder="abcdefghijklmnop"
                    />
                    <small className="field-help">
                      From https://&lt;ref&gt;.supabase.co in your Supabase project settings.
                    </small>
                  </div>
                  <div className="field-block">
                    <label htmlFor="sb-key">Publishable / anon key</label>
                    <input
                      id="sb-key"
                      type="password"
                      autoComplete="off"
                      value={sbKey}
                      onChange={(e) => setSbKey(e.target.value)}
                      placeholder="sb_publishable_… or eyJ…"
                    />
                    <small className="field-help">
                      Service-role keys are refused — Bulwark only tests what public visitors can
                      reach.
                    </small>
                  </div>
                </>
              )}

              {modalBrand === "firebase" && (
                <>
                  <div className="field-block">
                    <label htmlFor="fb-ref">Firebase project ID</label>
                    <input
                      id="fb-ref"
                      autoComplete="off"
                      autoFocus
                      value={sbRef}
                      onChange={(e) => setSbRef(e.target.value)}
                      placeholder="my-app-123"
                    />
                  </div>
                  <div className="field-block">
                    <label htmlFor="fb-url">Realtime Database URL (optional)</label>
                    <input
                      id="fb-url"
                      autoComplete="off"
                      value={sbUrl}
                      onChange={(e) => setSbUrl(e.target.value)}
                      placeholder="https://my-app-123-default-rtdb.firebaseio.com"
                    />
                  </div>
                  <div className="field-block">
                    <label htmlFor="fb-key">Public web API key (optional)</label>
                    <input
                      id="fb-key"
                      autoComplete="off"
                      value={sbKey}
                      onChange={(e) => setSbKey(e.target.value)}
                      placeholder="AIza… (never service-account JSON)"
                    />
                  </div>
                </>
              )}

              {modalBrand === "convex" && (
                <div className="field-block">
                  <label htmlFor="cvx-ref">Convex deployment slug</label>
                  <input
                    id="cvx-ref"
                    autoComplete="off"
                    autoFocus
                    value={sbRef}
                    onChange={(e) => setSbRef(e.target.value)}
                    placeholder="happy-otter-123"
                  />
                  <small className="field-help">From https://&lt;slug&gt;.convex.cloud.</small>
                </div>
              )}

              {modalBrand === "pocketbase" && (
                <div className="field-block">
                  <label htmlFor="pb-url">PocketBase URL</label>
                  <input
                    id="pb-url"
                    autoComplete="off"
                    autoFocus
                    value={sbUrl}
                    onChange={(e) => setSbUrl(e.target.value)}
                    placeholder="https://pb.yourdomain.com"
                  />
                </div>
              )}

              {modalBrand !== "github" && (
                <div className="field-block">
                  <label htmlFor="sb-name">Label (optional)</label>
                  <input
                    id="sb-name"
                    autoComplete="off"
                    value={sbName}
                    onChange={(e) => setSbName(e.target.value)}
                    placeholder="Production DB"
                  />
                </div>
              )}

              {localError && <p className="modal-error">{localError}</p>}
              <div className="modal-actions">
                <Button type="button" onClick={closeAddForm}>
                  Cancel
                </Button>
                <Button type="submit" dark disabled={busy !== null}>
                  {busy !== null ? "Connecting…" : `Connect ${activeModalSpec.label}`}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {webhookId && (
        <div className="modal-wrap">
          <button
            type="button"
            className="modal-scrim"
            onClick={() => setWebhookId(null)}
            aria-label="Close"
          />
          <div
            className="modal card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="webhook-title"
          >
            <div className="modal-head">
              <div className="modal-brand-head">
                <BrandTile brand="github" size="md" />
                <div>
                  <h2 id="webhook-title">GitHub push webhook</h2>
                  <p>Automatically scan repositories whenever new commits are pushed.</p>
                </div>
              </div>
              <button
                type="button"
                className="modal-close"
                onClick={() => setWebhookId(null)}
                aria-label="Close"
              >
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z" /></svg>
              </button>
            </div>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                if (webhookSecret.trim().length >= 16) void saveWebhookSecret(webhookId, webhookSecret);
              }}
            >
              <div className="verify-box">
                <small>PAYLOAD URL</small>
                <div className="code-line">
                  <code>{apiUrl(`/api/webhooks/github/${webhookId}`)}</code>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText(`url-${webhookId}`, apiUrl(`/api/webhooks/github/${webhookId}`))
                    }
                  >
                    {copiedId === `url-${webhookId}` ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
              <div className="field-block">
                <label htmlFor="webhook-secret">Webhook secret (16+ characters)</label>
                <input
                  id="webhook-secret"
                  type="password"
                  autoComplete="off"
                  autoFocus
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecretState(e.target.value)}
                  placeholder="Paste the same secret into GitHub Webhooks"
                />
              </div>
              {localError && <p className="modal-error">{localError}</p>}
              <div className="modal-actions">
                <Button type="button" onClick={() => setWebhookId(null)}>
                  Cancel
                </Button>
                <Button
                  type="submit"
                  dark
                  disabled={busy !== null || webhookSecret.trim().length < 16}
                >
                  {busy !== null ? "Saving…" : "Save secret"}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
