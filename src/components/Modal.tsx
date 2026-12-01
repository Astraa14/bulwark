import { useEffect, useState, type FormEvent } from "react";
import { KEY_PROVIDERS, STACK_OPTIONS } from "@/lib/scanOutcomes";
import {
  formatBackendBadge,
  normalizeRepoFullName,
  parseSiteBindings,
} from "@/lib/siteBindings";
import {
  createSite,
  listGitHubRepos,
  normalizeDomain,
  saveSiteBindings,
  scanLinkedLayers,
  scanSiteStackNow,
  setSiteStack,
  verifySite,
  type addConnection,
  type BackendProvider,
  type ConnectionRow,
  type GitHubRepoOption,
  type SiteRow,
  type SiteStack,
} from "@/lib/workspace";
import { BrandIcon, BrandTile } from "./BrandLogo";
import { Button, Dot } from "./Ui";

const BACKEND_TABS: { id: BackendProvider; label: string }[] = [
  { id: "supabase", label: "Supabase" },
  { id: "firebase", label: "Firebase" },
  { id: "convex", label: "Convex" },
  { id: "pocketbase", label: "PocketBase" },
];

export function Modal({
  type,
  close,
  onChanged,
  onAddKey,
  onAddConnection,
  connections = [],
  initialSite,
}: {
  type: "site" | "site-links" | "key";
  close: () => void;
  onChanged: () => void;
  onAddKey?: (input: { provider: string; key: string; label?: string; model?: string }) => Promise<unknown>;
  onAddConnection?: (input: Parameters<typeof addConnection>[0]) => Promise<ConnectionRow>;
  connections?: ConnectionRow[];
  initialSite?: SiteRow | null;
}) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [close]);

  const existingBindings = parseSiteBindings(initialSite);
  const githubConnections = connections.filter((c) => c.type === "github");
  const backendConnections = connections.filter((c) => c.type === "supabase");

  const [step, setStep] = useState<"form" | "verify" | "done">(
    type === "site" && initialSite ? "verify" : "form",
  );
  const [domain, setDomain] = useState("");
  const [stack, setStack] = useState<SiteStack>(initialSite?.stack ?? "nextjs-vercel");
  const [site, setSite] = useState<SiteRow | null>(initialSite ?? null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [method, setMethod] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  // Per-site GitHub repo state
  const initialGhConnId =
    existingBindings.githubConnectionId ?? githubConnections[0]?.id ?? "";
  const [ghMode, setGhMode] = useState<"none" | "existing" | "new">(() => {
    if (existingBindings.githubRepo) {
      return githubConnections.length > 0 ? "existing" : "new";
    }
    return "none";
  });
  const [selectedGhConnId, setSelectedGhConnId] = useState(initialGhConnId);
  const [selectedRepo, setSelectedRepo] = useState(existingBindings.githubRepo ?? "");
  const [repos, setRepos] = useState<GitHubRepoOption[]>([]);
  const [reposLoading, setReposLoading] = useState(false);
  const [ghUsername, setGhUsername] = useState("");
  const [ghToken, setGhToken] = useState("");
  const [ghNewRepo, setGhNewRepo] = useState("");
  const [loadingTokenRepos, setLoadingTokenRepos] = useState(false);

  // Per-site Database / Base state
  const [dbMode, setDbMode] = useState<"none" | "existing" | "new">(() => {
    if (existingBindings.backendConnectionId) return "existing";
    return "none";
  });
  const [selectedBackendId, setSelectedBackendId] = useState(
    existingBindings.backendConnectionId ?? backendConnections[0]?.id ?? "",
  );
  const [backendProvider, setBackendProvider] = useState<BackendProvider>("supabase");
  const [backendRef, setBackendRef] = useState("");
  const [backendUrl, setBackendUrl] = useState("");
  const [backendKey, setBackendKey] = useState("");
  const [backendName, setBackendName] = useState("");

  // BYOK AI key modal state
  const [provider, setProvider] = useState<keyof typeof KEY_PROVIDERS>("openai");
  const [keyValue, setKeyValue] = useState("");
  const [keyLabel, setKeyLabel] = useState("");
  const [keyModel, setKeyModel] = useState<string>(KEY_PROVIDERS.openai.model);

  useEffect(() => {
    if (ghMode !== "existing" || !selectedGhConnId) return;
    let active = true;
    setReposLoading(true);
    listGitHubRepos(selectedGhConnId)
      .then((list) => {
        if (!active) return;
        setRepos(list);
      })
      .catch(() => {
        if (active) setRepos([]);
      })
      .finally(() => {
        if (active) setReposLoading(false);
      });
    return () => {
      active = false;
    };
  }, [ghMode, selectedGhConnId]);

  const copy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(label);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      setError("Could not access the clipboard. Select the value and copy manually.");
    }
  };

  if (type === "key") {
    const submitKey = async (e: FormEvent) => {
      e.preventDefault();
      if (!onAddKey || busy) return;
      setBusy(true);
      setError(null);
      try {
        await onAddKey({
          provider,
          key: keyValue,
          label: keyLabel.trim() || undefined,
          model: keyModel.trim() || undefined,
        });
        onChanged();
        close();
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="modal-wrap">
        <button type="button" className="modal-scrim" onClick={close} aria-label="Close" />
        <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="modal-key-title">
          <div className="modal-head">
            <div>
              <h2 id="modal-key-title">Add an API key</h2>
              <p>Keys are encrypted server-side and never returned to the browser.</p>
            </div>
            <button type="button" className="modal-close" onClick={close} aria-label="Close">
              <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z"/></svg>
            </button>
          </div>
          <form onSubmit={submitKey}>
            <label>Provider</label>
            <select
              value={provider}
              onChange={(e) => {
                const next = e.target.value as keyof typeof KEY_PROVIDERS;
                setProvider(next);
                setKeyModel(KEY_PROVIDERS[next].model);
              }}
            >
              {Object.entries(KEY_PROVIDERS).map(([id, info]) => (
                <option value={id} key={id}>
                  {info.label}
                </option>
              ))}
            </select>
            <label>Secret key</label>
            <input
              type="password"
              value={keyValue}
              onChange={(e) => setKeyValue(e.target.value)}
              placeholder={KEY_PROVIDERS[provider].placeholder}
              autoComplete="off"
              autoFocus
            />
            <label>Label (optional)</label>
            <input
              value={keyLabel}
              onChange={(e) => setKeyLabel(e.target.value)}
              placeholder="Production"
            />
            <label>Model</label>
            <input value={keyModel} onChange={(e) => setKeyModel(e.target.value)} />
            {error && <p className="modal-error">{error}</p>}
            <Button type="submit" dark disabled={busy}>{busy ? "Saving…" : "Save key"}</Button>
            <p className="modal-note">
              Used only for explanations and workspace briefs you request. Bulwark cannot read the
              key back — it can only decrypt it on the server to call your provider.
            </p>
          </form>
        </div>
      </div>
    );
  }

  const connectAndLoadRepos = async () => {
    if (!onAddConnection || loadingTokenRepos || busy) return;
    setError(null);
    if (!ghUsername.trim()) {
      setError("Enter your GitHub username or organization first.");
      return;
    }
    if (!ghToken.trim()) {
      setError("Enter a read-only GitHub Personal Access Token first.");
      return;
    }
    setLoadingTokenRepos(true);
    try {
      const createdConn = await onAddConnection({
        type: "github",
        githubUsername: ghUsername.trim(),
        token: ghToken.trim(),
      });
      setSelectedGhConnId(createdConn.id);
      setGhMode("existing");
      setGhToken("");
      const loaded = await listGitHubRepos(createdConn.id).catch(() => []);
      setRepos(loaded);
      if (loaded[0] && !selectedRepo) {
        setSelectedRepo(loaded[0].full_name);
      }
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoadingTokenRepos(false);
    }
  };

  /**
   * Resolves (and creates if needed) the chosen GitHub repo + Data Backend
   * connections so the user only clicks ONE primary button.
   */
  const resolveBindingsOnSubmit = async (): Promise<{
    bindings: {
      githubConnectionId: string | null;
      githubRepo: string | null;
      backendConnectionId: string | null;
    };
    extraConnections: ConnectionRow[];
  }> => {
    const extraConnections: ConnectionRow[] = [];
    let githubConnectionId: string | null = null;
    let githubRepo: string | null = null;
    let backendConnectionId: string | null = null;

    if (ghMode === "existing" && selectedRepo.trim()) {
      const normalized = normalizeRepoFullName(selectedRepo);
      if (!normalized) {
        throw new Error("Choose a repository in owner/repo format (e.g. octocat/my-app).");
      }
      githubConnectionId = selectedGhConnId || githubConnections[0]?.id || null;
      githubRepo = normalized;
    } else if (ghMode === "new" && (ghUsername.trim() || ghToken.trim() || ghNewRepo.trim())) {
      if (!onAddConnection) throw new Error("GitHub connection handler unavailable.");
      if (!ghUsername.trim()) throw new Error("Enter your GitHub username or organization.");
      if (!ghToken.trim()) throw new Error("Enter a read-only GitHub token.");
      const rawRepo = ghNewRepo.trim().includes("/")
        ? ghNewRepo.trim()
        : ghNewRepo.trim()
          ? `${ghUsername.trim()}/${ghNewRepo.trim()}`
          : "";
      const normalized = normalizeRepoFullName(rawRepo);
      if (!normalized) {
        throw new Error("Enter the repository name for this website (e.g. my-app or owner/my-app).");
      }
      const createdGh = await onAddConnection({
        type: "github",
        githubUsername: ghUsername.trim(),
        token: ghToken.trim(),
      });
      extraConnections.push(createdGh);
      githubConnectionId = createdGh.id;
      githubRepo = normalized;
    }

    if (dbMode === "existing" && selectedBackendId) {
      backendConnectionId = selectedBackendId;
    } else if (
      dbMode === "new" &&
      (backendRef.trim() || backendUrl.trim() || backendKey.trim())
    ) {
      if (!onAddConnection) throw new Error("Database connection handler unavailable.");
      const createdDb = await onAddConnection({
        type: "supabase",
        backendProvider,
        projectRef: backendRef.trim(),
        projectUrl: backendUrl.trim() || undefined,
        projectName: backendName.trim() || undefined,
        apiKey: backendKey.trim() || undefined,
      });
      extraConnections.push(createdDb);
      backendConnectionId = createdDb.id;
    }

    return {
      bindings: { githubConnectionId, githubRepo, backendConnectionId },
      extraConnections,
    };
  };

  const renderLinkSelectors = () => (
    <div className="site-stack-attach">
      {/* 1. GitHub Repository for this website */}
      <div className={`attach-box ${ghMode !== "none" ? "open" : ""}`}>
        <div className="attach-box-head">
          <div className="attach-box-identity">
            <BrandTile brand="github" size="sm" />
            <div>
              <strong>Code repository</strong>
              <span>Optional · GitHub</span>
            </div>
          </div>
          {ghMode === "none" ? (
            <button
              type="button"
              className="attach-toggle"
              onClick={() =>
                setGhMode(githubConnections.length > 0 ? "existing" : "new")
              }
            >
              + Attach repo
            </button>
          ) : (
            <button
              type="button"
              className="attach-toggle subtle"
              onClick={() => {
                setGhMode("none");
                setSelectedRepo("");
              }}
            >
              None
            </button>
          )}
        </div>

        {ghMode === "existing" && (
          <div className="attach-box-body">
            {githubConnections.length > 1 && (
              <select
                value={selectedGhConnId}
                onChange={(e) => {
                  setSelectedGhConnId(e.target.value);
                  setSelectedRepo("");
                }}
                aria-label="GitHub account"
              >
                {githubConnections.map((c) => (
                  <option value={c.id} key={c.id}>
                    GitHub: @{c.githubUsername ?? c.label ?? "account"}
                  </option>
                ))}
              </select>
            )}
            {reposLoading ? (
              <p className="attach-hint">Loading repositories…</p>
            ) : repos.length > 0 ? (
              <select
                value={selectedRepo}
                onChange={(e) => {
                  if (e.target.value === "__new__") {
                    setGhMode("new");
                  } else {
                    setSelectedRepo(e.target.value);
                  }
                }}
                aria-label="Repository for this website"
              >
                <option value="">Choose repository for this website…</option>
                {repos.map((r) => (
                  <option value={r.full_name} key={r.full_name}>
                    {r.full_name} {r.private ? "(private)" : "(public)"}
                  </option>
                ))}
                <option value="__new__">+ Use another GitHub account…</option>
              </select>
            ) : (
              <input
                value={selectedRepo}
                onChange={(e) => setSelectedRepo(e.target.value)}
                placeholder="owner/repository (e.g. octocat/my-app)"
                autoComplete="off"
              />
            )}
            {repos.length === 0 && !reposLoading && (
              <button
                type="button"
                className="link-inline-btn"
                onClick={() => setGhMode("new")}
              >
                + Connect a different GitHub token
              </button>
            )}
          </div>
        )}

        {ghMode === "new" && (
          <div className="attach-box-body">
            <div className="attach-two-col">
              <input
                value={ghUsername}
                onChange={(e) => setGhUsername(e.target.value)}
                placeholder="GitHub username / org"
                autoComplete="off"
              />
              <input
                value={ghNewRepo}
                onChange={(e) => setGhNewRepo(e.target.value)}
                placeholder="Repo name (e.g. my-app)"
                autoComplete="off"
              />
            </div>
            <div className="attach-token-row">
              <input
                type="password"
                value={ghToken}
                onChange={(e) => setGhToken(e.target.value)}
                placeholder="Read-only GitHub token (Contents: Read)"
                autoComplete="off"
              />
              <button
                type="button"
                className="attach-toggle"
                disabled={loadingTokenRepos || busy}
                onClick={() => void connectAndLoadRepos()}
              >
                {loadingTokenRepos ? "Loading…" : "Load repos"}
              </button>
            </div>
            {githubConnections.length > 0 && (
              <button
                type="button"
                className="link-inline-btn"
                onClick={() => setGhMode("existing")}
              >
                ← Pick from already connected GitHub account
              </button>
            )}
          </div>
        )}
      </div>

      {/* 2. Database / Base for this website */}
      <div className={`attach-box ${dbMode !== "none" ? "open" : ""}`}>
        <div className="attach-box-head">
          <div className="attach-box-identity">
            <BrandTile
              brand={
                dbMode === "new"
                  ? backendProvider
                  : backendConnections.find((c) => c.id === selectedBackendId)?.backendProvider ??
                    "supabase"
              }
              size="sm"
            />
            <div>
              <strong>Database / Base</strong>
              <span>Optional · Supabase, Firebase, Convex, PocketBase</span>
            </div>
          </div>
          {dbMode === "none" ? (
            <button
              type="button"
              className="attach-toggle"
              onClick={() =>
                setDbMode(backendConnections.length > 0 ? "existing" : "new")
              }
            >
              + Attach base
            </button>
          ) : (
            <button
              type="button"
              className="attach-toggle subtle"
              onClick={() => {
                setDbMode("none");
              }}
            >
              None
            </button>
          )}
        </div>

        {dbMode === "existing" && (
          <div className="attach-box-body">
            <select
              value={selectedBackendId}
              onChange={(e) => {
                if (e.target.value === "__new__") {
                  setDbMode("new");
                } else {
                  setSelectedBackendId(e.target.value);
                }
              }}
              aria-label="Database for this website"
            >
              <option value="">Choose database for this website…</option>
              {backendConnections.map((c) => (
                <option value={c.id} key={c.id}>
                  {formatBackendBadge(c)}
                </option>
              ))}
              <option value="__new__">+ Connect a new database…</option>
            </select>
          </div>
        )}

        {dbMode === "new" && (
          <div className="attach-box-body">
            <div className="provider-pills" role="tablist" aria-label="Database provider">
              {BACKEND_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  className={`summary-chip provider-chip ${backendProvider === tab.id ? "active" : ""}`}
                  onClick={() => {
                    setBackendProvider(tab.id);
                    setError(null);
                  }}
                >
                  <BrandIcon brand={tab.id} size={13} />
                  {tab.label}
                </button>
              ))}
            </div>
            {backendProvider === "supabase" && (
              <>
                <input
                  value={backendRef}
                  onChange={(e) => setBackendRef(e.target.value)}
                  placeholder="Supabase project ref (from https://<ref>.supabase.co)"
                  autoComplete="off"
                />
                <input
                  type="password"
                  value={backendKey}
                  onChange={(e) => setBackendKey(e.target.value)}
                  placeholder="Publishable / anon key (service_role refused)"
                  autoComplete="off"
                />
              </>
            )}
            {backendProvider === "firebase" && (
              <>
                <input
                  value={backendRef}
                  onChange={(e) => setBackendRef(e.target.value)}
                  placeholder="Firebase project ID (e.g. my-app-123)"
                  autoComplete="off"
                />
                <input
                  value={backendUrl}
                  onChange={(e) => setBackendUrl(e.target.value)}
                  placeholder="Realtime DB URL (optional, https://...firebaseio.com)"
                  autoComplete="off"
                />
              </>
            )}
            {backendProvider === "convex" && (
              <input
                value={backendRef}
                onChange={(e) => setBackendRef(e.target.value)}
                placeholder="Convex deployment slug (e.g. happy-otter-123)"
                autoComplete="off"
              />
            )}
            {backendProvider === "pocketbase" && (
              <input
                value={backendUrl}
                onChange={(e) => setBackendUrl(e.target.value)}
                placeholder="PocketBase URL (e.g. https://pb.yourdomain.com)"
                autoComplete="off"
              />
            )}
            <input
              value={backendName}
              onChange={(e) => setBackendName(e.target.value)}
              placeholder="Label (optional, e.g. Production DB)"
              autoComplete="off"
            />
            {backendConnections.length > 0 && (
              <button
                type="button"
                className="link-inline-btn"
                onClick={() => setDbMode("existing")}
              >
                ← Pick from already connected databases
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );

  // Mode: editing Repo & Base for an existing website
  if (type === "site-links" && initialSite) {
    const saveLinks = async (e: FormEvent) => {
      e.preventDefault();
      if (busy) return;
      setBusy(true);
      setError(null);
      try {
        const { bindings, extraConnections } = await resolveBindingsOnSubmit();
        await saveSiteBindings(initialSite.id, bindings);
        const updatedSite: SiteRow = {
          ...initialSite,
          display_name: JSON.stringify({ v: 1, ...bindings }),
        };
        const mergedConnections = [...connections, ...extraConnections];
        void scanLinkedLayers(updatedSite, mergedConnections).then(onChanged);
        onChanged();
        close();
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="modal-wrap">
        <button type="button" className="modal-scrim" onClick={close} aria-label="Close" />
        <div className="modal card modal-wide" role="dialog" aria-modal="true" aria-labelledby="modal-links-title">
          <div className="modal-head">
            <div>
              <h2 id="modal-links-title">Repo &amp; base for {initialSite.domain}</h2>
              <p>
                Connect the repository and database that power this website so Bulwark scans and
                correlates them together.
              </p>
            </div>
            <button type="button" className="modal-close" onClick={close} aria-label="Close">
              <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z"/></svg>
            </button>
          </div>
          <form onSubmit={saveLinks}>
            {renderLinkSelectors()}
            {error && <p className="modal-error">{error}</p>}
            <div className="modal-actions">
              <Button type="button" onClick={close} disabled={busy}>
                Cancel
              </Button>
              <Button type="submit" dark disabled={busy}>
                {busy ? "Saving…" : "Save & scan"}
              </Button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  const submitDomain = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const clean = normalizeDomain(domain);
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean)) {
        throw new Error("Enter a valid domain, e.g. myapp.com");
      }
      const { bindings, extraConnections } = await resolveBindingsOnSubmit();
      const created = await createSite(clean, bindings);
      if (stack) {
        await setSiteStack(created.id, stack).catch(() => undefined);
      }
      const fullSite: SiteRow = { ...created, stack };
      setSite(fullSite);
      setStep("verify");
      const mergedConnections = [...connections, ...extraConnections];
      if (bindings.githubRepo || bindings.backendConnectionId) {
        void scanLinkedLayers(fullSite, mergedConnections).then(onChanged);
      }
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const verify = async () => {
    if (!site || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await verifySite(site.id);
      setMethod(res.method);
      setStep("done");
      onChanged();
      void scanSiteStackNow({ ...site, status: "verified" }, connections)
        .then(onChanged)
        .catch(() => undefined);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-wrap">
      <button type="button" className="modal-scrim" onClick={close} aria-label="Close" />
      <div className="modal card modal-wide" role="dialog" aria-modal="true" aria-labelledby="modal-site-title">
        <div className="modal-head">
          <div>
            <h2 id="modal-site-title">
              {step === "form"
                ? "Add a website"
                : step === "verify"
                  ? `Verify ${site?.domain ?? "domain"}`
                  : "Website verified"}
            </h2>
            <p>
              {step === "form"
                ? "Enter your domain, and optionally attach its repository and database."
                : step === "verify"
                  ? "Confirm you control this domain with a DNS TXT record or HTML meta tag."
                  : "Bulwark is now scanning your website alongside any linked repository and database."}
            </p>
          </div>
          <button type="button" className="modal-close" onClick={close} aria-label="Close">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z"/></svg>
          </button>
        </div>

        {step === "form" && (
          <form onSubmit={submitDomain}>
            <div className="domain-stack-row">
              <div>
                <label htmlFor="site-domain-input">Website domain</label>
                <input
                  id="site-domain-input"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  placeholder="myapp.com"
                  autoFocus
                />
              </div>
              <div>
                <label htmlFor="site-stack-select">Framework</label>
                <select
                  id="site-stack-select"
                  value={stack}
                  onChange={(e) => setStack(e.target.value as SiteStack)}
                >
                  {STACK_OPTIONS.map((opt) => (
                    <option value={opt.value} key={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {renderLinkSelectors()}

            {error && <p className="modal-error">{error}</p>}
            <Button type="submit" dark disabled={busy}>
              {busy ? "Adding…" : "Add website →"}
            </Button>
            <p className="modal-note">
              Read-only checks across your live website, GitHub repository, and database. You can
              also attach or change a site&apos;s repo and base anytime in Sites.
            </p>
          </form>
        )}

        {step === "verify" && site && (
          <>
            <div className="verify-box">
              <small>OPTION 1 — DNS TXT RECORD</small>
              <div className="code-line">
                <code>_bulwark.{site.domain}</code>
                <button type="button" onClick={() => copy("dns", `_bulwark.${site.domain}`)}>
                  {copied === "dns" ? "Copied" : "Copy"}
                </button>
              </div>
              <div className="code-line">
                <code className="token">{site.verify_token}</code>
                <button type="button" onClick={() => copy("token", site.verify_token)}>
                  {copied === "token" ? "Copied" : "Copy"}
                </button>
              </div>
              <ol className="verify-steps">
                <li>Add a <code>TXT</code> record at the host above with this token.</li>
                <li>Wait for DNS propagation, then click Verify now.</li>
              </ol>
            </div>
            <div className="verify-box">
              <small>OPTION 2 — HTML META TAG IN &lt;HEAD&gt;</small>
              <div className="code-line">
                <code className="token">{`<meta name="bulwark-verify" content="${site.verify_token}" />`}</code>
                <button
                  type="button"
                  onClick={() =>
                    copy("meta", `<meta name="bulwark-verify" content="${site.verify_token}" />`)
                  }
                >
                  {copied === "meta" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>
            {error && <p className="modal-error">{error}</p>}
            <div className="modal-actions">
              <Button dark onClick={verify} disabled={busy}>
                {busy ? "Checking…" : "Verify now"}
              </Button>
              <Button onClick={close} disabled={busy}>
                Verify later
              </Button>
            </div>
          </>
        )}

        {step === "done" && site && (
          <div className="success">
            <Dot tone="healthy" />
            <h2>{site.domain} is verified</h2>
            <p className="modal-note">
              Ownership confirmed via {method === "dns" ? "DNS TXT" : "HTML meta tag"}. First scan
              is running now.
            </p>
            <Button dark onClick={close}>
              Done
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
