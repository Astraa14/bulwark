import { detectUnconnectedBackends } from "@/lib/correlation";
import type { ConnectionRow, FindingRow, SiteRow } from "@/lib/workspace";
import { Dot } from "./Ui";

function formatProviders(connections: ConnectionRow[]): string {
  const backends = connections.filter((c) => c.type === "supabase");
  if (!backends.length) return "Not connected";
  const names = [
    ...new Set(
      backends.map((b) => {
        const p = b.backendProvider ?? "supabase";
        return `${p[0].toUpperCase()}${p.slice(1)}`;
      }),
    ),
  ];
  return `${backends.length} connected (${names.join(", ")})`;
}

export function StackCoverageBar({
  sites,
  connections,
  findings,
  onAddSite,
  onOpenConnections,
}: {
  sites: SiteRow[];
  connections: ConnectionRow[];
  findings: FindingRow[];
  onAddSite: () => void;
  onOpenConnections: () => void;
}) {
  const verifiedSites = sites.filter((s) => s.status === "verified").length;
  const ghConnections = connections.filter((c) => c.type === "github");
  const backendConnections = connections.filter((c) => c.type === "supabase");
  const hints = detectUnconnectedBackends(findings, sites, connections);

  return (
    <section className="card stack-coverage-bar" aria-label="3-layer full-stack security coverage">
      <div className="stack-layer">
        <div className="stack-layer-top">
          <span className="layer-num">1</span>
          <strong>Live Domain</strong>
          <Dot tone={verifiedSites > 0 ? "healthy" : sites.length > 0 ? "medium" : "low"} />
        </div>
        <small>
          {verifiedSites > 0
            ? `${verifiedSites} verified domain${verifiedSites === 1 ? "" : "s"} scanning`
            : sites.length > 0
              ? `${sites.length} awaiting verification`
              : "TLS, headers, JS chunks & subdomains"}
        </small>
        <button type="button" className="setting-edit-btn" onClick={onAddSite}>
          {sites.length > 0 ? "+ Add domain" : "+ Add first site"}
        </button>
      </div>

      <div className="stack-layer">
        <div className="stack-layer-top">
          <span className="layer-num">2</span>
          <strong>Code Repository</strong>
          <Dot tone={ghConnections.length > 0 ? "healthy" : "low"} />
        </div>
        <small>
          {ghConnections.length > 0
            ? `GitHub connected (${ghConnections.map((g) => g.githubUsername ?? "repo").join(", ")})`
            : "API routes, webhooks, SQL/SSRF & lockfiles"}
        </small>
        <button type="button" className="setting-edit-btn" onClick={onOpenConnections}>
          {ghConnections.length > 0 ? "Scan / schedule →" : "+ Connect GitHub"}
        </button>
      </div>

      <div className="stack-layer">
        <div className="stack-layer-top">
          <span className="layer-num">3</span>
          <strong>Data &amp; Auth Backend</strong>
          <Dot tone={backendConnections.length > 0 ? "healthy" : hints.length > 0 ? "high" : "low"} />
        </div>
        <small>
          {backendConnections.length > 0
            ? formatProviders(connections)
            : hints.length > 0
              ? `Detected ${hints[0].provider} (${hints[0].projectRef}) on ${hints[0].fromDomain}`
              : "Supabase, Firebase, Convex or PocketBase"}
        </small>
        <button type="button" className="setting-edit-btn" onClick={onOpenConnections}>
          {backendConnections.length > 0 ? "Manage backends →" : "+ Connect backend"}
        </button>
      </div>
    </section>
  );
}
