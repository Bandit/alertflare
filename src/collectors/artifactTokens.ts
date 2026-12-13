/**
 * Artifacts repository tokens: Git credentials scoped to one repo.
 *
 *   GET /accounts/{id}/artifacts/namespaces                          (limit, cursor)
 *   GET /accounts/{id}/artifacts/namespaces/{ns}/repos               (limit, cursor)
 *   GET /accounts/{id}/artifacts/namespaces/{ns}/repos/{repo}/tokens (state, page, per_page <= 100)
 *   Permission: Account > Artifacts > Read
 *
 * Builds mint short-lived tokens on every push, so their audit-log entries
 * only go into the daily rollup. This collector looks at the tokens
 * themselves: a token's lifetime (expires_at - created_at) separates a build's
 * token from one a person made to keep.
 *
 *   active write token living longer than ARTIFACTS_TOKEN_MAX_HOURS   urgent
 *   active read token living longer than that                         warning
 *
 * Each token is reported once. Token values are never returned by the list
 * endpoint; token ids are truncated in notifications.
 *
 * One request per repo. With more repos than ARTIFACTS_MAX_REPOS_PER_RUN,
 * runs take turns through them, so every repo is checked eventually. Without
 * the permission (401/403) the collector skips quietly.
 *
 * Checked against the live API (2026-12): the namespace's name field is
 * `namespace`; namespaces and repos honour `limit` and ignore `page`; tokens
 * reject per_page > 100. Cursor paging for namespaces and repos is from the
 * docs and was not exercised (the account had one page).
 */
import { CloudflareApiError, type CloudflareClient } from "../cf/client";
import { dashLink } from "../cf/zones";
import { truncateToken } from "../lib/normalise";
import type { Collector, Finding } from "../types";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const LIST_LIMIT = 200;

export interface ArtifactsNamespace {
  namespace: string;
}

export interface ArtifactsRepo {
  name: string;
}

export interface ArtifactsToken {
  id: string;
  scope: string;
  state: string;
  created_at: string;
  expires_at?: string | null;
}

export interface ArtifactTokensState {
  /** "<namespace>/<repo>" the next run starts from (rotation through repos). */
  next?: string;
  /** Non-urgent findings from hourly runs, held for the next daily digest. */
  pending?: Finding[];
}

export interface RepoTokens {
  namespace: string;
  repo: string;
  tokens: ArtifactsToken[];
}

/** Lifetime in ms; Infinity when the token never expires. */
export function lifetime(t: ArtifactsToken): number {
  if (!t.expires_at) return Infinity;
  return Date.parse(t.expires_at) - Date.parse(t.created_at);
}

function describeLifetime(ms: number): string {
  if (!Number.isFinite(ms)) return "never expires";
  if (ms >= 2 * DAY) return `valid for ${Math.round(ms / DAY)} days`;
  return `valid for ${Math.round(ms / HOUR)} hours`;
}

export function assessTokens(repos: RepoTokens[], opts: { maxHours: number; timezone: string }): Finding[] {
  const findings: Finding[] = [];
  const limit = opts.maxHours * HOUR;
  const date = (iso: string) =>
    new Intl.DateTimeFormat("en-GB", { timeZone: opts.timezone, dateStyle: "medium" }).format(new Date(iso));
  for (const { namespace, repo, tokens } of repos) {
    for (const t of tokens) {
      if (t.state !== "active") continue;
      const life = lifetime(t);
      if (!(life > limit)) continue;
      const write = t.scope !== "read";
      findings.push({
        source: "artifact-tokens",
        fingerprint: `long-lived|${namespace}/${repo}|${t.id}`,
        kind: "event",
        severity: write ? "urgent" : "warning",
        zone: "account",
        summary: `Long-lived ${write ? "write" : "read"} token on Artifacts repo ${namespace}/${repo}`,
        details: [
          `Token ${truncateToken(t.id)}, created ${date(t.created_at)}, ${describeLifetime(life)}${t.expires_at ? ` (until ${date(t.expires_at)})` : ""}`,
          write
            ? "It can push to the repo. If you didn't create it, revoke it"
            : "It can clone the repo. If you didn't create it, revoke it",
        ],
        link: dashLink(undefined, "artifacts"),
      });
    }
  }
  return findings;
}

/** Repos to check this run, starting at `next` and wrapping around. */
export function pickRepos(all: string[], next: string | undefined, max: number): { pick: string[]; next?: string } {
  if (all.length <= max) return { pick: all };
  let start = next ? all.findIndex((r) => r >= next) : 0;
  if (start < 0) start = 0;
  const pick = Array.from({ length: max }, (_, i) => all[(start + i) % all.length]!);
  return { pick, next: all[(start + max) % all.length] };
}

async function listCursor<T>(cf: CloudflareClient, path: string, maxPages: number): Promise<T[]> {
  const out: T[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const sep = path.includes("?") ? "&" : "?";
    const env = await cf.getEnvelope<T[]>(`${path}${sep}limit=${LIST_LIMIT}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
    out.push(...(env.result ?? []));
    cursor = env.result_info?.cursor;
    if (!cursor || (env.result ?? []).length === 0) break;
  }
  return out;
}

export const artifactTokens: Collector = {
  id: "artifact-tokens",
  label: "Artifacts repository tokens",
  schedules: ["daily", "hourly"],

  async collect(ctx) {
    const { cf, config } = ctx;
    const prev = ctx.previousState as ArtifactTokensState | undefined;
    const base = `/accounts/${ctx.env.CF_ACCOUNT_ID}/artifacts/namespaces`;
    const enc = encodeURIComponent;
    let all: string[];
    try {
      const namespaces = await listCursor<ArtifactsNamespace>(cf, base, 2);
      all = [];
      for (const ns of namespaces) {
        const repos = await listCursor<ArtifactsRepo>(cf, `${base}/${enc(ns.namespace)}/repos?sort=name&direction=asc`, 2);
        all.push(...repos.map((r) => `${ns.namespace}/${r.name}`));
      }
    } catch (err) {
      if (err instanceof CloudflareApiError && [401, 403].includes(err.status)) {
        ctx.log("no permission (add Account > Artifacts > Read to enable); skipping");
        return { findings: [] };
      }
      throw err;
    }
    all.sort();
    const { pick, next } = pickRepos(all, prev?.next, config.artifactsMaxReposPerRun);

    const checked: RepoTokens[] = [];
    for (const key of pick) {
      const slash = key.indexOf("/");
      const namespace = key.slice(0, slash);
      const repo = key.slice(slash + 1);
      const tokens = await cf.getAllPages<ArtifactsToken>(`${base}/${enc(namespace)}/repos/${enc(repo)}/tokens?state=active`, 100, 3);
      checked.push({ namespace, repo, tokens });
    }

    const findings = assessTokens(checked, { maxHours: config.artifactsTokenMaxHours, timezone: config.timezone });
    const active = checked.reduce((n, r) => n + r.tokens.length, 0);
    if (ctx.schedule === "hourly") {
      // Hourly sends only urgent items; the rest wait in state for the digest.
      const held = new Map((prev?.pending ?? []).map((f) => [f.fingerprint, f]));
      for (const f of findings) if (f.severity !== "urgent") held.set(f.fingerprint, f);
      return { findings: findings.filter((f) => f.severity === "urgent"), newState: { next, pending: [...held.values()] } };
    }
    const seen = new Set(findings.map((f) => f.fingerprint));
    return {
      findings: [...findings, ...(prev?.pending ?? []).filter((f) => !seen.has(f.fingerprint))],
      newState: { next },
      stats: { account: { "artifact repos": all.length, "active repo tokens": active } },
    };
  },
};
