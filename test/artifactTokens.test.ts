import { describe, expect, it } from "vitest";
import {
  artifactTokens,
  assessTokens,
  lifetime,
  pickRepos,
  type ArtifactTokensState,
  type ArtifactsToken,
} from "../src/collectors/artifactTokens";
import { CloudflareClient } from "../src/cf/client";
import type { CollectorContext } from "../src/types";
import { jsonResponse, testConfig, testEnv } from "./helpers";

const NOW = Date.parse("2026-11-10T19:00:00Z");
const HOUR = 3_600_000;
const iso = (ms: number) => new Date(ms).toISOString();
const tok = (id: string, scope: "read" | "write", hours: number | null, state = "active"): ArtifactsToken => ({
  id,
  scope,
  state,
  created_at: iso(NOW - HOUR),
  expires_at: hours === null ? null : iso(NOW - HOUR + hours * HOUR),
});
const opts = { maxHours: 24, timezone: "UTC" };

describe("assessTokens", () => {
  it("ignores short-lived build tokens, read or write", () => {
    const tokens = [tok("aaaaaaaaaaaaaaaa", "read", 1), tok("bbbbbbbbbbbbbbbb", "write", 1), tok("cccccccccccccccc", "write", 24)];
    expect(assessTokens([{ namespace: "default", repo: "app", tokens }], opts)).toEqual([]);
  });

  it("long-lived write token is urgent, long-lived read token a warning", () => {
    const tokens = [tok("1111111111111111", "write", 365 * 24), tok("2222222222222222", "read", 48)];
    const f = assessTokens([{ namespace: "default", repo: "app", tokens }], opts);
    expect(f.map((x) => [x.severity, x.summary])).toEqual([
      ["urgent", "Long-lived write token on Artifacts repo default/app"],
      ["warning", "Long-lived read token on Artifacts repo default/app"],
    ]);
    expect(f[0]).toMatchObject({ kind: "event", fingerprint: "long-lived|default/app|1111111111111111" });
    expect(f[0]!.details![0]).toContain("valid for 365 days");
    expect(f[0]!.details![0]).toContain("11111111…");
    expect(f[1]!.details![0]).toContain("valid for 2 days");
  });

  it("treats a token without expiry as long-lived", () => {
    expect(lifetime(tok("x", "write", null))).toBe(Infinity);
    const f = assessTokens([{ namespace: "default", repo: "app", tokens: [tok("3333333333333333", "write", null)] }], opts);
    expect(f[0]!.details![0]).toContain("never expires");
  });

  it("skips revoked and expired tokens", () => {
    const tokens = [tok("4444444444444444", "write", 999, "revoked"), tok("5555555555555555", "write", 999, "expired")];
    expect(assessTokens([{ namespace: "default", repo: "app", tokens }], opts)).toEqual([]);
  });

  it("honours a custom threshold", () => {
    const tokens = [tok("6666666666666666", "write", 48)];
    expect(assessTokens([{ namespace: "default", repo: "app", tokens }], { ...opts, maxHours: 72 })).toEqual([]);
  });
});

describe("pickRepos", () => {
  const all = ["ns/a", "ns/b", "ns/c", "ns/d", "ns/e"];
  it("checks everything when it fits", () => expect(pickRepos(all, undefined, 10)).toEqual({ pick: all }));
  it("rotates through the rest across runs, wrapping around", () => {
    const r1 = pickRepos(all, undefined, 2);
    expect(r1).toEqual({ pick: ["ns/a", "ns/b"], next: "ns/c" });
    const r2 = pickRepos(all, r1.next, 2);
    expect(r2).toEqual({ pick: ["ns/c", "ns/d"], next: "ns/e" });
    expect(pickRepos(all, r2.next, 2)).toEqual({ pick: ["ns/e", "ns/a"], next: "ns/b" });
  });
  it("copes with a remembered repo that was deleted", () => {
    expect(pickRepos(all, "ns/bb", 2).pick).toEqual(["ns/c", "ns/d"]);
    expect(pickRepos(all, "zz/z", 2).pick).toEqual(["ns/a", "ns/b"]);
  });
});

describe("collector", () => {
  const ok = (result: unknown, result_info: unknown = {}) => jsonResponse({ success: true, errors: [], result, result_info });
  const tokens = [tok("7777777777777777", "write", 365 * 24), tok("8888888888888888", "read", 48), tok("9999999999999999", "write", 1)];

  function ctx(schedule: "daily" | "hourly", previousState: unknown, status = 200) {
    const urls: string[] = [];
    const cf = new CloudflareClient("t", 20, async (url) => {
      const u = String(url);
      urls.push(u);
      if (status !== 200) return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }], result: null }, status);
      if (u.includes("/tokens")) return ok(tokens, { page: 1, per_page: 100, total_pages: 1, count: tokens.length, total_count: tokens.length });
      if (u.includes("/repos")) return ok([{ name: "app" }]);
      return ok([{ namespace: "default" }]);
    });
    const c = { env: testEnv(), config: testConfig(), cf, zones: async () => [], now: new Date(NOW), previousState, schedule, log: () => {} } as CollectorContext;
    return { c, urls };
  }

  it("skips quietly without permission", async () => {
    expect(await artifactTokens.collect(ctx("daily", undefined, 403).c)).toEqual({ findings: [] });
  });

  it("asks for active tokens only, with valid paging", async () => {
    const { c, urls } = ctx("daily", undefined);
    await artifactTokens.collect(c);
    expect(urls.find((u) => u.includes("/tokens"))).toMatch(/\/namespaces\/default\/repos\/app\/tokens\?state=active&page=1&per_page=100$/);
    expect(urls.find((u) => u.endsWith("/namespaces?limit=200"))).toBeDefined();
  });

  it("hourly sends urgent findings and holds warnings for the digest", async () => {
    const hourly = await artifactTokens.collect(ctx("hourly", undefined).c);
    expect(hourly.findings.map((f) => f.severity)).toEqual(["urgent"]);
    const state = hourly.newState as ArtifactTokensState;
    expect(state.pending!.map((f) => f.severity)).toEqual(["warning"]);

    const daily = await artifactTokens.collect(ctx("daily", state).c);
    expect(daily.findings.map((f) => f.severity).sort()).toEqual(["urgent", "warning"]);
    expect((daily.newState as ArtifactTokensState).pending).toBeUndefined();
    expect(daily.stats).toEqual({ account: { "artifact repos": 1, "active repo tokens": 3 } });
  });
});
