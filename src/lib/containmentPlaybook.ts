import type { FindingRow } from "./workspace.ts";

export type ContainmentPlaybook = {
  headline: string;
  urgencyLabel: string;
  providerLabel: string | null;
  revokeUrl: string | null;
  steps: string[];
};

const SECRET_PROVIDER_CONSOLES: Record<string, { label: string; url: string }> = {
  openai: { label: "OpenAI API Keys", url: "https://platform.openai.com/api-keys" },
  anthropic: { label: "Anthropic Console Keys", url: "https://console.anthropic.com/settings/keys" },
  stripe: { label: "Stripe API Keys", url: "https://dashboard.stripe.com/apikeys" },
  stripe_restricted: { label: "Stripe API Keys", url: "https://dashboard.stripe.com/apikeys" },
  supabase_service_role: { label: "Supabase Dashboard", url: "https://supabase.com/dashboard" },
  supabase_secret_key: { label: "Supabase Dashboard", url: "https://supabase.com/dashboard" },
  github: { label: "GitHub Access Tokens", url: "https://github.com/settings/tokens" },
  google: {
    label: "Google Cloud Credentials",
    url: "https://console.cloud.google.com/apis/credentials",
  },
  aws: {
    label: "AWS IAM Security Credentials",
    url: "https://console.aws.amazon.com/iam/home#/security_credentials",
  },
  groq: { label: "Groq Cloud Keys", url: "https://console.groq.com/keys" },
  huggingface: { label: "Hugging Face Tokens", url: "https://huggingface.co/settings/tokens" },
  resend: { label: "Resend API Keys", url: "https://resend.com/api-keys" },
  sendgrid: { label: "SendGrid API Keys", url: "https://app.sendgrid.com/settings/api_keys" },
  linear: { label: "Linear API Settings", url: "https://linear.app/settings/api" },
  slack: { label: "Slack Apps Console", url: "https://api.slack.com/apps" },
};

function formatSpanMs(ms: number): string {
  const clamped = Math.max(0, ms);
  const mins = Math.round(clamped / 60_000);
  if (mins < 1) return "< 1m";
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 48) return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
  const days = Math.round(hours / 24);
  return `${days}d`;
}

/**
 * Computes human-readable exposure duration from `first_seen_at` so builders can
 * track Time-To-Own / Time-To-Resolve (MTTR) directly on each finding.
 */
export function exposureWindowLabel(finding: FindingRow, nowMs = Date.now()): string {
  const firstMs = Date.parse(finding.first_seen_at);
  if (!Number.isFinite(firstMs)) return "—";
  if (finding.status === "resolved") {
    const lastMs = Date.parse(finding.last_seen_at);
    const windowMs = Number.isFinite(lastMs) ? Math.max(0, lastMs - firstMs) : 0;
    return windowMs < 60_000
      ? "Resolved after initial scan"
      : `Active for ${formatSpanMs(windowMs)} before resolution`;
  }
  return `Open for ${formatSpanMs(nowMs - firstMs)}`;
}

/**
 * Returns an immediate 1-minute containment runbook for high-blast-radius
 * findings where deleting code alone is insufficient (leaked live credentials,
 * public databases/buckets, subdomain takeovers, compromised scripts, or wallet
 * drain endpoints). Returns `null` for routine hardening checks.
 */
export function getContainmentPlaybook(finding: FindingRow): ContainmentPlaybook | null {
  const key = finding.check_key;

  if (
    key.startsWith("secret_") ||
    key.startsWith("history_secret_") ||
    key === "client_exposed_secret_env" ||
    key === "exposed_env" ||
    key === "exposed_env_local" ||
    key === "exposed_config_file"
  ) {
    const slug = key.replace(/^history_secret_/, "").replace(/^secret_/, "");
    const provider = SECRET_PROVIDER_CONSOLES[slug] ?? null;
    const isHistory = key.startsWith("history_secret_");
    return {
      headline: "Contain in 60 seconds — revoke the credential before editing code",
      urgencyLabel: "Credential compromise",
      providerLabel: provider ? `Revoke in ${provider.label} ↗` : null,
      revokeUrl: provider?.url ?? null,
      steps: [
        provider
          ? `Revoke or roll this key immediately in ${provider.label} — deleting the file from git or redeploying does NOT invalidate an already-scraped key.`
          : "Rotate this credential or database password immediately in your provider dashboard — redeploying code alone leaves the leaked secret valid.",
        "Review recent API usage / billing logs in the provider console for unexpected spikes or unauthorized IP addresses.",
        isHistory
          ? "Confirm no live copy remains in HEAD, then mark this historical finding resolved or acknowledged once the key is rotated."
          : "Move the new secret into a server-only environment variable, deploy, and click Re-check now below.",
      ],
    };
  }

  if (
    key === "supabase_anon_readable_table" ||
    key === "site_supabase_anon_exposure" ||
    key === "supabase_table_no_rls"
  ) {
    const dashboardUrl =
      finding.url && finding.url.startsWith("https://supabase.com/dashboard")
        ? finding.url
        : "https://supabase.com/dashboard";
    return {
      headline: "Contain in 60 seconds — enable Row Level Security immediately",
      urgencyLabel: "Public table exposure",
      providerLabel: "Open Supabase Policies ↗",
      revokeUrl: dashboardUrl,
      steps: [
        "Open the table in Supabase Table Editor → Policies and toggle Enable RLS immediately (deny-by-default stops unauthenticated reads in <5 seconds).",
        "Add a scoped SELECT/INSERT/UPDATE/DELETE policy (`auth.uid() = user_id`) and commit the matching SQL migration to git.",
        "Click Re-check now in Bulwark to verify `anon` can no longer read rows.",
      ],
    };
  }

  if (key === "supabase_public_storage") {
    const bucketUrl =
      finding.url && finding.url.startsWith("https://supabase.com/dashboard")
        ? finding.url
        : "https://supabase.com/dashboard";
    return {
      headline: "Contain in 60 seconds — switch bucket visibility to Private",
      urgencyLabel: "Public file exposure",
      providerLabel: "Open Supabase Storage ↗",
      revokeUrl: bucketUrl,
      steps: [
        "In Supabase Storage → Buckets, edit the bucket and turn off Public bucket immediately.",
        "Update your app to issue short-lived `createSignedUrl()` links for authorized users.",
        "Click Re-check now to verify public listing is closed.",
      ],
    };
  }

  if (
    key === "site_firebase_open_db" ||
    key === "firestore_open_rules" ||
    key === "firebase_firestore_open_collection" ||
    key === "firebase_rtdb_open_read" ||
    key === "firebase_storage_public_bucket"
  ) {
    const fbUrl =
      finding.url && finding.url.startsWith("https://console.firebase.google.com")
        ? finding.url
        : "https://console.firebase.google.com/";
    return {
      headline: "Contain in 60 seconds — lock Firebase Test Mode rules",
      urgencyLabel: "Open Firebase backend",
      providerLabel: "Open Firebase Rules ↗",
      revokeUrl: fbUrl,
      steps: [
        "Open Firebase Console → Firestore / Realtime Database / Storage → Rules and replace `if true` with `if request.auth != null` immediately and click Publish.",
        "Scope paths to the authenticated owner (`request.auth.uid == userId`) and commit `firestore.rules` / `storage.rules` to git.",
        "Click Re-check now to confirm unauthenticated queries return 403.",
      ],
    };
  }

  if (key === "pocketbase_public_collection") {
    const adminUrl =
      finding.url && finding.url.startsWith("https://") ? finding.url : null;
    return {
      headline: "Contain in 60 seconds — lock PocketBase Collection API Rules",
      urgencyLabel: "Public PocketBase collection",
      providerLabel: adminUrl ? "Open PocketBase Admin ↗" : null,
      revokeUrl: adminUrl,
      steps: [
        "Open PocketBase Admin (`/_/`) → Collections → API Rules and change empty public List/View rules (`\"\"`) to `@request.auth.id != \"\"` (or locked admin-only).",
        "Scope sensitive collections (`users`, `orders`, `messages`) to the owning user (`id = @request.auth.id`).",
        "Click Re-check now in Bulwark to verify unauthenticated listing is closed.",
      ],
    };
  }

  if (key === "dns_dangling_cname") {
    return {
      headline: "Contain in 60 seconds — delete the dangling DNS CNAME record",
      urgencyLabel: "Subdomain hijack risk",
      providerLabel: null,
      revokeUrl: null,
      steps: [
        "Log into your DNS registrar (Cloudflare, Route53, Vercel Domains, Namecheap) and delete this subdomain's CNAME record immediately.",
        "If the subdomain is still needed, bind the custom domain inside your active hosting project first before recreating DNS.",
        "Rotate any domain-wide cookies or OAuth redirect URIs that trusted this subdomain, then click Re-check now.",
      ],
    };
  }

  if (key === "compromised_script_source") {
    return {
      headline: "Contain in 60 seconds — strip the external script tag & redeploy",
      urgencyLabel: "Supply-chain IoC",
      providerLabel: null,
      revokeUrl: null,
      steps: [
        "Remove the flagged `<script src=...>` tag from your HTML shell or root layout and trigger an immediate production redeploy.",
        "Invalidate active user sessions if the compromised script had access to non-HttpOnly tokens or sensitive forms.",
        "Click Re-check now once the new deployment is live.",
      ],
    };
  }

  if (key === "ai_route_without_auth") {
    return {
      headline: "Contain in 60 seconds — cap provider spend & gate the endpoint",
      urgencyLabel: "Wallet-drain exposure",
      providerLabel: null,
      revokeUrl: null,
      steps: [
        "Set a hard monthly spend cap in your AI provider's billing settings right now so automated bots cannot run up an uncapped bill.",
        "Paste the AI editor fix prompt below to require `auth.getUser()` / session verification and per-IP rate limiting before calling the model.",
        "Deploy and click Re-check now.",
      ],
    };
  }

  return null;
}
