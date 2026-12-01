import { useState } from "react";
import { buildFixPrompt } from "@/lib/fixPrompt";
import { findingImpactSummary, isShipBlocker } from "@/lib/scanOutcomes";
import { relTime, shortDate, type BackendProvider, type FindingRow, type FindingStatus } from "@/lib/workspace";
import { BrandTile } from "./BrandLogo";
import { Dot } from "./Ui";

function detectFindingBrand(f: FindingRow): "github" | BackendProvider {
  if (f.platform === "github") return "github";
  const res = String(f.resource ?? "").toLowerCase();
  if (res.startsWith("firebase:")) return "firebase";
  if (res.startsWith("convex:")) return "convex";
  if (res.startsWith("pocketbase:")) return "pocketbase";
  return "supabase";
}

export function PlatformFindingsSection({
  findings,
  loading,
  onSetStatus,
  onOpenFinding,
}: {
  findings: FindingRow[];
  loading: boolean;
  onSetStatus: (id: string, status: FindingStatus) => Promise<void>;
  onOpenFinding: (finding: FindingRow) => void;
}) {
  const [busyIds, setBusyIds] = useState<Set<string>>(new Set());
  const [copiedPromptId, setCopiedPromptId] = useState<string | null>(null);

  const githubFindings = findings.filter((f) => f.platform === "github");
  const backendFindings = findings.filter((f) => f.platform === "supabase");

  const setStatus = async (id: string, status: FindingStatus) => {
    setBusyIds((prev) => new Set([...prev, id]));
    try {
      await onSetStatus(id, status);
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const copyPrompt = async (finding: FindingRow) => {
    try {
      await navigator.clipboard.writeText(
        buildFixPrompt(finding, finding.resource ?? finding.platform ?? "platform scan"),
      );
      setCopiedPromptId(finding.id);
      window.setTimeout(() => setCopiedPromptId(null), 1800);
    } catch {
      // Ignore clipboard failures in inline list actions.
    }
  };

  const renderFinding = (f: FindingRow) => {
    const brand = detectFindingBrand(f);
    const cleanTarget = String(f.resource ?? "—").replace(/^(?:firebase|convex|pocketbase):/i, "");
    return (
      <div className="record platform-finding-row" key={f.id}>
        <div className="record-head">
          <div className="platform-finding-main">
            <BrandTile brand={brand} size="sm" />
            <div className="record-title">
              <div className="threat-title-line">
                <h3>{f.title}</h3>
                {isShipBlocker(f) && <span className="tag critical blocker-pill">Ship-blocker</span>}
              </div>
              <p>
                <code>{cleanTarget}</code> · {relTime(f.last_seen_at)}
                {f.status === "ignored" && f.ignored_until
                  ? ` · snoozed until ${shortDate(f.ignored_until)}`
                  : ""}
              </p>
              <p className="platform-finding-impact">{findingImpactSummary(f)}</p>
            </div>
          </div>
          <span className="record-status">
            <span className="severity">
              <Dot tone={f.severity} />
              {f.severity}
            </span>
            <span className={`tag status-tag status-${f.status}`}>{f.status}</span>
          </span>
        </div>

        <div className="record-actions">
          <select
            value={f.status}
            onChange={(e) => void setStatus(f.id, e.target.value as FindingStatus)}
            disabled={busyIds.has(f.id)}
            className="status-select"
            aria-label={`Status for ${f.title}`}
          >
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="ignored">Ignored</option>
          </select>
          <button type="button" className="button dark" onClick={() => onOpenFinding(f)}>
            View details →
          </button>
          <button type="button" className="button" onClick={() => void copyPrompt(f)}>
            {copiedPromptId === f.id ? "Copied prompt" : "Copy fix prompt"}
          </button>
        </div>
      </div>
    );
  };

  return (
    <section className="card setting-list">
      <div className="setting-title">
        <h3>Platform findings</h3>
        <p>
          Exposures detected across your connected GitHub repositories and database backends
          (Supabase, Firebase, Convex, and PocketBase).
        </p>
      </div>
      {loading ? (
        <p className="muted pad">Loading platform findings…</p>
      ) : findings.length === 0 ? (
        <div className="key-empty">
          <p>No platform findings recorded yet.</p>
          <span className="key-empty-hint">
            Connect and scan a repository or database in Platform connections to see findings here.
          </span>
        </div>
      ) : (
        <>
          {githubFindings.length > 0 && (
            <>
              <div className="group-head">
                <h3>Code Repositories ({githubFindings.length})</h3>
                <p>Secrets, commit history, auth checks, and dependencies</p>
              </div>
              {githubFindings.map(renderFinding)}
            </>
          )}
          {backendFindings.length > 0 && (
            <>
              <div className="group-head">
                <h3>Databases &amp; Backends ({backendFindings.length})</h3>
                <p>Public tables, security rules, CORS, and storage buckets</p>
              </div>
              {backendFindings.map(renderFinding)}
            </>
          )}
        </>
      )}
    </section>
  );
}
