import type { Env } from "./types";
import { DEFAULT_AUDIT_IGNORE } from "./collectors/auditLogs";
import { DEFAULT_OWN_RULE_SOURCES } from "./lib/classify";

/**
 * Generic scanner paths. Matches here are counted (for the weekly heartbeat)
 * but never alerted on, regardless of method or volume.
 *
 * Glob syntax: `*` matches any run of characters (including `/`), `?` one
 * character. Matching is case-insensitive and against the *raw* path
 * (no query string).
 */
export const DEFAULT_IGNORE_PATHS = [
  "/wp-*",
  "*/wp-admin*",
  "*/wp-includes*",
  "*/wp-content*",
  "*/wp-login*",
  "*/xmlrpc.php*",
  "*.php",
  "*.php7",
  "*.asp",
  "*.aspx",
  "*.jsp",
  "*.cgi",
  "/cgi-bin/*",
  "*/.env*",
  "*/.git/*",
  "*/.git",
  "*/.svn/*",
  "*/.hg/*",
  "*/.ds_store",
  "*/.aws/*",
  "*/.ssh/*",
  "*/.vscode/*",
  "*/.idea/*",
  "/phpmyadmin*",
  "/pma*",
  "/myadmin*",
  "/admin.php*",
  "/boaform/*",
  "/actuator*",
  "/vendor/phpunit*",
  "/owa/*",
  "/ecp/*",
  "/autodiscover*",
  "/remote/login*",
  "/geoserver*",
  "/solr/*",
  "/hnap1*",
  "/sdk",
  "/shell*",
  "/console*",
  "/server-status*",
  "/config.json",
  "/config.js",
  "/backup*",
  "*.sql",
  "*.bak",
  "*.zip",
  "*.tar.gz",
  "/robots.txt",
  "/sitemap.xml",
  "/favicon.ico",
  "/ads.txt",
  "/security.txt",
  "/.well-known/security.txt",
  // path traversal / LFI probes
  "*../*",
  "*..%2f*",
  "*/proc/self/*",
  "*/etc/passwd*",
  "*/win.ini*",
  // common secret probes under /api
  "/api/env",
  "/api/.env*",
];

/** Paths that make an otherwise-ordinary blocked request "interesting". */
export const DEFAULT_INTERESTING_PATHS = ["/api/*"];

/** Login endpoints (POST) watched by login-activity. */
export const DEFAULT_LOGIN_PATHS = ["/auth/*"];

export interface Config {
  dryRun: boolean;
  /** "postmark" or "cloudflare" (send_email binding). */
  notifier: "postmark" | "cloudflare";
  postmarkStream: string;
  emailFrom: string;
  emailTo: string[];
  ignorePaths: string[];
  interestingPaths: string[];
  interestingMethods: string[];
  /** Hits from a single ASN on one fingerprint before it is interesting. */
  asnRepeatThreshold: number;
  /** Minimum hits/day before a path- or method-based match is reported. */
  minHits: number;
  /** GraphQL sources treated as "your own rules" (see classify.ts). */
  ownRuleSources: string[];
  /** Truncate random-looking hostname labels in notifications. */
  redactHostnames: boolean;
  /** Re-report a recurring finding when count >= previous * multiplier. */
  volumeJumpMultiplier: number;
  /** Ignore volume jumps where the new count is below this. */
  volumeJumpMinCount: number;
  /** Forget a reported fingerprint after this many days unseen. */
  forgetAfterDays: number;
  /** Local day (in `timezone`) for the weekly heartbeat. 0=Sun..6=Sat. */
  heartbeatWeekday: number;
  timezone: string;
  /** Only these zones (names), empty = all. */
  zoneInclude: string[];
  zoneExclude: string[];
  disabledCollectors: string[];
  /** Max zones processed per invocation (subrequest budget). */
  maxZonesPerRun: number;
  /** Countries considered "normal" for logins; empty = learn from history only. */
  loginHomeCountries: string[];
  /** Login endpoints watched by the login-activity collector (POST only). */
  loginPaths: string[];
  /** Login POSTs per host that count as a burst (per hour hourly, per 24h daily). */
  loginBurstThreshold: number;
  /** Distinct client IPs per host per 24h that count as unusual. */
  loginDistinctIps: number;
  /** Look up each domain at its registry (RDAP / WHOIS) for the hijack check. */
  registryLookups: boolean;
  /** Warn this many days before a domain expires (if auto-renew isn't on). */
  domainExpiryWarnDays: number;
  /** Minutes a tunnel must be down before the urgent alert. */
  tunnelDownGraceMinutes: number;
  /** audit entries whose description contains any of these are ignored */
  auditIgnore: string[];
  auditIncludeSystem: boolean;
  /** Artifacts repository tokens living longer than this are reported. */
  artifactsTokenMaxHours: number;
  /** Repos whose tokens are checked per run (one request each). */
  artifactsMaxReposPerRun: number;
}

function list(v: unknown): string[] {
  if (typeof v !== "string") return [];
  return v
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function num(v: unknown, fallback: number): number {
  if (typeof v !== "string" || v.trim() === "") return fallback;
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function bool(v: unknown): boolean {
  return typeof v === "string" && ["1", "true", "yes", "on"].includes(v.trim().toLowerCase());
}

const WEEKDAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

function weekday(v: unknown, fallback: number): number {
  if (typeof v !== "string") return fallback;
  const i = WEEKDAYS.indexOf(v.trim().slice(0, 3).toLowerCase());
  return i >= 0 ? i : fallback;
}

export function loadConfig(env: Env): Config {
  const replaceIgnore = list(env.IGNORE_PATHS);
  return {
    dryRun: bool(env.DRY_RUN),
    notifier:
      env.NOTIFIER === "cloudflare" || env.NOTIFIER === "postmark"
        ? env.NOTIFIER
        : typeof env.POSTMARK_SERVER_TOKEN === "string" && env.POSTMARK_SERVER_TOKEN
          ? "postmark"
          : "cloudflare",
    postmarkStream: typeof env.POSTMARK_MESSAGE_STREAM === "string" && env.POSTMARK_MESSAGE_STREAM ? env.POSTMARK_MESSAGE_STREAM : "outbound",
    emailFrom: typeof env.EMAIL_FROM === "string" ? env.EMAIL_FROM : "",
    emailTo: list(env.EMAIL_TO),
    ignorePaths: [
      ...(replaceIgnore.length ? replaceIgnore : DEFAULT_IGNORE_PATHS),
      ...list(env.EXTRA_IGNORE_PATHS),
    ],
    interestingPaths: list(env.INTERESTING_PATHS).length
      ? list(env.INTERESTING_PATHS)
      : DEFAULT_INTERESTING_PATHS,
    interestingMethods: (list(env.INTERESTING_METHODS).length
      ? list(env.INTERESTING_METHODS)
      : ["POST", "PUT", "PATCH", "DELETE"]
    ).map((m) => m.toUpperCase()),
    asnRepeatThreshold: num(env.ASN_REPEAT_THRESHOLD, 50),
    minHits: num(env.MIN_HITS, 3),
    ownRuleSources: list(env.OWN_RULE_SOURCES).length ? list(env.OWN_RULE_SOURCES) : DEFAULT_OWN_RULE_SOURCES,
    redactHostnames: env.REDACT_HOSTNAMES === undefined ? true : bool(env.REDACT_HOSTNAMES),
    volumeJumpMultiplier: num(env.VOLUME_JUMP_MULTIPLIER, 3),
    volumeJumpMinCount: num(env.VOLUME_JUMP_MIN_COUNT, 20),
    forgetAfterDays: num(env.FORGET_AFTER_DAYS, 30),
    heartbeatWeekday: weekday(env.HEARTBEAT_DAY, 1),
    timezone: typeof env.TIMEZONE === "string" && env.TIMEZONE ? env.TIMEZONE : "UTC",
    zoneInclude: list(env.ZONES_INCLUDE).map((z) => z.toLowerCase()),
    zoneExclude: list(env.ZONES_EXCLUDE).map((z) => z.toLowerCase()),
    disabledCollectors: list(env.DISABLED_COLLECTORS),
    maxZonesPerRun: num(env.MAX_ZONES_PER_RUN, 10),
    loginHomeCountries: list(env.LOGIN_HOME_COUNTRIES).map((c) => c.toUpperCase()),
    loginPaths: env.LOGIN_PATHS === undefined ? DEFAULT_LOGIN_PATHS : list(env.LOGIN_PATHS),
    loginBurstThreshold: num(env.LOGIN_BURST_THRESHOLD, 30),
    loginDistinctIps: num(env.LOGIN_DISTINCT_IPS, 10),
    registryLookups: env.REGISTRY_LOOKUPS === undefined ? true : bool(env.REGISTRY_LOOKUPS),
    domainExpiryWarnDays: num(env.DOMAIN_EXPIRY_WARN_DAYS, 30),
    tunnelDownGraceMinutes: num(env.TUNNEL_DOWN_GRACE_MINUTES, 5),
    auditIgnore: [
      ...(list(env.AUDIT_IGNORE).length ? list(env.AUDIT_IGNORE) : DEFAULT_AUDIT_IGNORE),
      ...list(env.AUDIT_EXTRA_IGNORE),
    ],
    auditIncludeSystem: bool(env.AUDIT_INCLUDE_SYSTEM),
    artifactsTokenMaxHours: num(env.ARTIFACTS_TOKEN_MAX_HOURS, 24),
    artifactsMaxReposPerRun: Math.max(1, num(env.ARTIFACTS_MAX_REPOS_PER_RUN, 10)),
  };
}
