import { useEffect, useState, type FormEvent } from "react";
import { KEY_PROVIDERS, STACK_OPTIONS } from "@/lib/scanOutcomes";
import {
  createSite,
  scanSiteNow,
  setSiteStack,
  verifySite,
  type addConnection,
  type BackendProvider,
  type ConnectionRow,
  type SiteRow,
  type SiteStack,
} from "@/lib/workspace";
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
  onGoConnections,
  connections = [],
  initialSite,
}: {
  type: "site" | "key";
  close: () => void;
  onChanged: () => void;
  onAddKey?: (input: { provider: string; key: string; label?: string; model?: string }) => Promise<unknown>;
  onAddConnection?: (input: Parameters<typeof addConnection>[0]) => Promise<unknown>;
  onGoConnections?: () => void;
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

  const [step, setStep] = useState<"form" | "verify" | "layers">(initialSite ? "verify" : "form");
  const [domain, setDomain] = useState("");
  const [stack, setStack] = useState<SiteStack>("nextjs-vercel");
  const [site, setSite] = useState<SiteRow | null>(initialSite ?? null);
  const [verifiedNow, setVerifiedNow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [method, setMethod] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  // Inline Layer 2 (GitHub) & Layer 3 (Data Backend) quick-connect state
  const [showGhForm, setShowGhForm] = useState(false);
  const [ghUsername, setGhUsername] = useState("");
  const [ghToken, setGhToken] = useState("");
  const [ghConnectedLocal, setGhConnectedLocal] = useState(false);

  const [showBackendForm, setShowBackendForm] = useState(false);
  const [backendProvider, setBackendProvider] = useState<BackendProvider>("supabase");
  const [backendRef, setBackendRef] = useState("");
  const [backendUrl, setBackendUrl] = useState("");
  const [backendKey, setBackendKey] = useState("");
  const [backendName, setBackendName] = useState("");
  const [backendConnectedLocal, setBackendConnectedLocal] = useState(false);
  const [layerNotice, setLayerNotice] = useState<string | null>(null);

  // BYOK AI key modal state
  const [provider, setProvider] = useState<keyof typeof KEY_PROVIDERS>("openai");
  const [keyValue, setKeyValue] = useState("");
  const [keyLabel, setKeyLabel] = useState("");
  const [keyModel, setKeyModel] = useState<string>(KEY_PROVIDERS.openai.model);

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

  const submitDomain = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const created = await createSite(domain);
      if (stack) {
        await setSiteStack(created.id, stack).catch(() => undefined);
      }
      setSite({ ...created, stack });
      setStep("verify");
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
      setVerifiedNow(true);
      setStep("layers");
      onChanged();
      scanSiteNow(site.id).then(onChanged).catch(() => undefined);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const connectGitHubInline = async (e: FormEvent) => {
    e.preventDefault();
    if (!onAddConnection || busy) return;
    setBusy(true);
    setError(null);
    setLayerNotice(null);
    try {
      if (!ghUsername.trim()) throw new Error("Enter your GitHub username or organization.");
      if (!ghToken.trim()) throw new Error("Enter a read-only Personal Access Token.");
      await onAddConnection({
        type: "github",
        githubUsername: ghUsername.trim(),
        token: ghToken.trim(),
      });
      setGhConnectedLocal(true);
      setShowGhForm(false);
      setGhUsername("");
      setGhToken("");
      setLayerNotice("GitHub connected. You can pick repositories to scan anytime.");
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const connectBackendInline = async (e: FormEvent) => {
    e.preventDefault();
    if (!onAddConnection || busy) return;
    setBusy(true);
    setError(null);
    setLayerNotice(null);
    try {
      await onAddConnection({
        type: "supabase",
        backendProvider,
        projectRef: backendRef.trim(),
        projectUrl: backendUrl.trim() || undefined,
        projectName: backendName.trim() || undefined,
        apiKey: backendKey.trim() || undefined,
      });
      setBackendConnectedLocal(true);
      setShowBackendForm(false);
      setBackendRef("");
      setBackendUrl("");
      setBackendKey("");
      setBackendName("");
      setLayerNotice(`${backendProvider[0].toUpperCase()}${backendProvider.slice(1)} backend connected.`);
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const hasGitHub = ghConnectedLocal || connections.some((c) => c.type === "github");
  const hasBackend = backendConnectedLocal || connections.some((c) => c.type === "supabase");
  const stepNum = step === "form" ? 1 : step === "verify" ? 2 : 3;

  return (
    <div className="modal-wrap">
      <button type="button" className="modal-scrim" onClick={close} aria-label="Close" />
      <div className="modal card modal-wide" role="dialog" aria-modal="true" aria-labelledby="modal-site-title">
        <div className="modal-head">
          <div>
            <small className="modal-step-kicker">STEP {stepNum} OF 3 · FULL-STACK PROTECTION</small>
            <h2 id="modal-site-title">
              {step === "form"
                ? "Add your project"
                : step === "verify"
                  ? "Verify domain ownership"
                  : "Connect your code & backend"}
            </h2>
            <p>
              {step === "form"
                ? "Start with your live domain and stack — next you can link your repo and database."
                : step === "verify"
                  ? "Prove you control this domain with DNS or a meta tag."
                  : "Bulwark is strongest when your Website, GitHub Repo, and Data Backend work together."}
            </p>
          </div>
          <button type="button" className="modal-close" onClick={close} aria-label="Close">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z"/></svg>
          </button>
        </div>

        {step === "form" && (
          <form onSubmit={submitDomain}>
            <label htmlFor="site-domain-input">Live domain</label>
            <input
              id="site-domain-input"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="myapp.com"
              autoFocus
            />
            <label htmlFor="site-stack-select">App stack</label>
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
            {error && <p className="modal-error">{error}</p>}
            <Button type="submit" dark disabled={busy}>
              {busy ? "Adding…" : "Continue →"}
            </Button>
            <p className="modal-note">
              Bulwark is 100% read-only across all 3 layers: your live domain, your GitHub
              repository, and your data backend (Supabase, Firebase, Convex, PocketBase, or SQL).
            </p>
          </form>
        )}

        {step === "verify" && site && (
          <>
            <p className="modal-note">
              Choose one method. DNS is fastest, or continue to connect your repo &amp; backend while
              DNS propagates.
            </p>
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
                <li>In your DNS provider, add a <code>TXT</code> record at the name above.</li>
                <li>Paste the token as its value, with nothing else in the record.</li>
                <li>Wait for propagation, then press Verify now.</li>
              </ol>
            </div>
            <div className="verify-box">
              <small>OPTION 2 — HTML META TAG IN THE HOMEPAGE &lt;HEAD&gt;</small>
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
              <ol className="verify-steps">
                <li>Paste the tag into the <code>&lt;head&gt;</code> of your homepage&apos;s HTML and deploy.</li>
                <li>Press Verify now.</li>
              </ol>
            </div>
            {error && <p className="modal-error">{error}</p>}
            <div className="modal-actions">
              <Button dark onClick={verify} disabled={busy}>
                {busy ? "Checking…" : "Verify now"}
              </Button>
              <Button
                onClick={() => {
                  setError(null);
                  setStep("layers");
                }}
                disabled={busy}
              >
                Continue to Repo &amp; Backend →
              </Button>
            </div>
          </>
        )}

        {step === "layers" && (
          <div className="layers-step">
            {layerNotice && <p className="save-note">{layerNotice}</p>}
            {error && <p className="modal-error">{error}</p>}

            <div className="layer-checklist">
              <div className="layer-item connected">
                <div className="layer-item-head">
                  <div>
                    <span className="layer-num">1</span>
                    <strong>Live Website · {site?.domain}</strong>
                  </div>
                  <span className="tag">
                    <Dot tone={verifiedNow ? "healthy" : "medium"} />
                    {verifiedNow
                      ? `Verified (${method === "dns" ? "DNS TXT" : "meta tag"})`
                      : "Pending DNS verify"}
                  </span>
                </div>
                <p>
                  {verifiedNow
                    ? "First external scan is running now (TLS, headers, lazy JS chunks, takeover CNAMEs)."
                    : "Saved in Sites — click Verify once your DNS record propagates."}
                </p>
              </div>

              <div className={`layer-item ${hasGitHub ? "connected" : ""}`}>
                <div className="layer-item-head">
                  <div>
                    <span className="layer-num">2</span>
                    <strong>Code Repository · GitHub</strong>
                  </div>
                  {hasGitHub ? (
                    <span className="tag">
                      <Dot tone="healthy" />
                      Connected
                    </span>
                  ) : onAddConnection ? (
                    <Button onClick={() => setShowGhForm((v) => !v)}>
                      {showGhForm ? "Close" : "+ Connect GitHub"}
                    </Button>
                  ) : null}
                </div>
                <p>
                  Catches server-side bugs Website scans cannot see: unauthenticated AI routes,
                  unsigned Stripe webhooks, SSRF, SQL/shell injection, Convex/Server Action auth
                  gaps, lockfile CVEs, and git-history secrets.
                </p>
                {showGhForm && !hasGitHub && (
                  <form className="inline-layer-form" onSubmit={connectGitHubInline}>
                    <input
                      value={ghUsername}
                      onChange={(e) => setGhUsername(e.target.value)}
                      placeholder="GitHub username or org (e.g. octocat)"
                      autoComplete="off"
                    />
                    <input
                      type="password"
                      value={ghToken}
                      onChange={(e) => setGhToken(e.target.value)}
                      placeholder="Fine-grained PAT (Contents: Read-only)"
                      autoComplete="off"
                    />
                    <Button type="submit" dark disabled={busy}>
                      {busy ? "Connecting…" : "Save GitHub connection"}
                    </Button>
                  </form>
                )}
              </div>

              <div className={`layer-item ${hasBackend ? "connected" : ""}`}>
                <div className="layer-item-head">
                  <div>
                    <span className="layer-num">3</span>
                    <strong>Data &amp; Auth Backend</strong>
                  </div>
                  {hasBackend ? (
                    <span className="tag">
                      <Dot tone="healthy" />
                      Connected
                    </span>
                  ) : onAddConnection ? (
                    <Button onClick={() => setShowBackendForm((v) => !v)}>
                      {showBackendForm ? "Close" : "+ Connect Backend"}
                    </Button>
                  ) : null}
                </div>
                <p>
                  Read-only live checks for <strong>Supabase</strong>, <strong>Firebase</strong>,{" "}
                  <strong>Convex</strong>, or <strong>PocketBase</strong> (0 bytes of user row data
                  read). Using Prisma, Drizzle, or Neon Postgres? Connecting GitHub in Layer 2
                  automatically scans your SQL, Server Actions, and DB URIs.
                </p>
                {showBackendForm && !hasBackend && (
                  <form className="inline-layer-form" onSubmit={connectBackendInline}>
                    <div className="provider-pills" role="tablist" aria-label="Backend provider">
                      {BACKEND_TABS.map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          className={`summary-chip ${backendProvider === tab.id ? "active" : ""}`}
                          onClick={() => {
                            setBackendProvider(tab.id);
                            setError(null);
                          }}
                        >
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
                          placeholder="Firebase project ID (e.g. my-vibe-app-123)"
                          autoComplete="off"
                        />
                        <input
                          value={backendUrl}
                          onChange={(e) => setBackendUrl(e.target.value)}
                          placeholder="Realtime DB URL (optional, https://...firebaseio.com)"
                          autoComplete="off"
                        />
                        <input
                          value={backendKey}
                          onChange={(e) => setBackendKey(e.target.value)}
                          placeholder="Public web API key AIza... (optional — never service account)"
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
                      placeholder="Display label (optional, e.g. Production DB)"
                      autoComplete="off"
                    />
                    <Button type="submit" dark disabled={busy}>
                      {busy ? "Connecting…" : `Save ${backendProvider} backend`}
                    </Button>
                  </form>
                )}
              </div>
            </div>

            <div className="modal-actions">
              {hasGitHub && onGoConnections && (
                <Button
                  onClick={() => {
                    close();
                    onGoConnections();
                  }}
                >
                  Choose repo &amp; run scans →
                </Button>
              )}
              <Button dark onClick={close}>
                {hasGitHub || hasBackend ? "Done" : "Finish with website only"}
              </Button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
