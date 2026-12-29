// Behavioural smoke for /admin/ui i18n (Батч 5.4, T-151); exit 0 = clean.
// Executes main.js in a node `vm` against a Proxy DOM stub, once per locale
// dictionary, and calls every render function on sample data. It collects every
// string assigned to the stub (textContent/innerHTML/title/placeholder/attributes)
// and fails on (a) a raw dictionary key echoed back (t() echoes a missing key),
// (b) an unsubstituted {token}, (c) any exception, (d) a footer whose mandated
// licence anchors were not substituted in. Control: with an empty dictionary it
// must fail (~228 findings) - if it ever passes there, the stub stopped observing.
//
// NOT covered, on purpose: the async bootstrap IIFE and setLocale() (fetch is
// stubbed to fail everything except the dictionaries), real layout/CSS, real
// Intl.PluralRules values for n, and event handlers. It is not a substitute for
// a live browser check - that gap is recorded in KNOWN-LIMITATIONS.md.
// Runs in CI as the `ui-smoke` job in .github/workflows/ci.yml; locally: node crates/dnsqb-service/ui/smoke.js
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const UI = __dirname;
const assigned = [];
function stub(name) {
  const store = {};
  const target = function () {};
  return new Proxy(target, {
    get(_t, p) {
      if (p === Symbol.toPrimitive) return () => "";
      if (p === "then") return undefined;
      if (p === "dataset") return {};
      if (p === "length") return 0;
      if (p === Symbol.iterator) return function* () {};
      if (p in store) return store[p];
      return (store[p] = stub(name + "." + String(p)));
    },
    set(_t, p, v) {
      store[p] = v;
      if (typeof v === "string") assigned.push([name + "." + String(p), v]);
      return true;
    },
    apply(_t, _this, args) {
      for (const a of args) if (typeof a === "string") assigned.push([name + "()", a]);
      return stub(name + "()");
    },
    construct() { return stub(name + "#new"); },
  });
}
const dicts = {};
for (const f of fs.readdirSync(path.join(UI, "i18n"))) {
  if (f.endsWith(".json")) dicts[f.slice(0, -5)] = JSON.parse(fs.readFileSync(path.join(UI, "i18n", f), "utf8"));
}
const doc = stub("document");
// T-249: createElement is tracked per element, so the a11y check below can ask
// every JS-built form field for an id/name and an accessible name.
const created = [];
const recOf = new WeakMap();
function elStub(rec) {
  const store = {};
  rec.dataset = {};
  rec.listeners = rec.listeners || {};
  const proxy = new Proxy(function () {}, {
    get(_t, p) {
      if (p === Symbol.toPrimitive) return () => "";
      if (p === "then") return undefined;
      if (p === "dataset") return rec.dataset;
      if (p === "length") return 0;
      if (p === Symbol.iterator) return function* () {};
      if (p in store) return store[p];
      if (p === "getBoundingClientRect") return () => ({ top: 0 });
      if (p === "contains") return () => false;
      if (p === "addEventListener") return (type, fn) => { (rec.listeners[type] = rec.listeners[type] || []).push(fn); };
      if (p === "setAttribute") return (a, v) => { rec.attrs[a] = String(v); if (typeof v === "string") assigned.push([`<${rec.tag}>.attr(${a})`, v]); };
      if (["appendChild", "append", "prepend", "insertBefore", "replaceChildren"].includes(p)) {
        return (...kids) => { for (const k of kids) { const r = recOf.get(k); if (r) r.parent = rec; } return kids[0]; };
      }
      return (store[p] = stub(`<${rec.tag}>.${String(p)}`));
    },
    set(_t, p, v) {
      store[p] = v;
      rec.props[p] = v;
      if (typeof v === "string") assigned.push([`<${rec.tag}>.${String(p)}`, v]);
      return true;
    },
    apply() { return stub(`<${rec.tag}>()`); },
  });
  rec.proxy = proxy;
  recOf.set(proxy, rec);
  return proxy;
}
doc.createElement = (tag) => {
  const rec = { tag: String(tag).toLowerCase(), props: {}, attrs: {}, parent: null };
  created.push(rec);
  return elStub(rec);
};
function fieldA11yProblems(rec) {
  if (!["input", "select", "textarea"].includes(rec.tag) || rec.props.type === "hidden") return [];
  const id = rec.props.id || rec.attrs.id;
  const out = [];
  if (!id && !(rec.props.name || rec.attrs.name)) out.push("no id/name");
  // A wrapping <label> names the field only if some node inside it carries text
  // (a switch label holding just the track/thumb spans names nothing).
  const within = (r, anc) => { for (let p = r; p; p = p.parent) if (p === anc) return true; return false; };
  const hasText = (r) => typeof r.props.textContent === "string" && r.props.textContent.trim() !== "";
  let inLabel = false;
  for (let p = rec.parent; p; p = p.parent) {
    if (p.tag === "label" && created.some((r) => within(r, p) && hasText(r))) inLabel = true;
  }
  const forLabel = id && created.some((r) => r.tag === "label" && (r.props.htmlFor === id || r.attrs.for === id));
  if (!(rec.attrs["aria-label"] || rec.props.ariaLabel || rec.attrs["aria-labelledby"] || rec.props.title || rec.attrs.title || inLabel || forLabel)) {
    out.push("no accessible name");
  }
  return out;
}
const intervals = [];
const ctx = {
  document: doc, console: { log() {}, error() {}, warn() {} },
  navigator: { language: "en", userAgent: "Chrome/1 Test", clipboard: null },
  localStorage: { getItem: () => null, setItem() {} },
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  location: { hash: "", pathname: "/admin/ui", search: "" },
  history: { replaceState() {} },
  addEventListener() {},
  setTimeout: () => 0, setInterval: (fn) => { intervals.push(fn); return 0; }, clearTimeout() {},
  fetch: async (url) => {
    const m = /\/admin\/ui\/i18n\/(.+)\.json$/.exec(url);
    if (m) return { ok: true, json: async () => dicts[m[1]] };
    return { ok: false, status: 599, json: async () => ({}) };
  },
  URLSearchParams, Headers, AbortController, Intl, Date, Math, JSON, Object, Array, Set, Map, Number, String, Promise, Error, RegExp, Infinity, isFinite,
};
ctx.window = ctx;
const html = fs.readFileSync(path.join(UI, "index.html"), "utf8");
const staticEls = [];
function fakeEl(kind, value) {
  const el = { dataset: {}, _kind: kind, _value: value };
  const dsKey = { i18n: "i18n", html: "i18nHtml", attr: "i18nAttr" }[kind];
  el.dataset[dsKey] = value;
  ["textContent", "innerHTML"].forEach((prop) => {
    let cur = "";
    Object.defineProperty(el, prop, { get: () => cur, set: (v) => { cur = v; assigned.push([`static[${kind}:${value}].${prop}`, v]); } });
  });
  el.setAttribute = (a, v) => assigned.push([`static[${kind}:${value}].attr(${a})`, v]);
  el.hidden = false;
  staticEls.push(el);
  return el;
}
const byAttr = { "[data-i18n]": [], "[data-i18n-html]": [], "[data-i18n-attr]": [] };
for (const m of html.matchAll(/data-i18n="([^"]+)"/g)) byAttr["[data-i18n]"].push(fakeEl("i18n", m[1]));
for (const m of html.matchAll(/data-i18n-html="([^"]+)"/g)) byAttr["[data-i18n-html]"].push(fakeEl("html", m[1]));
for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) byAttr["[data-i18n-attr]"].push(fakeEl("attr", m[1]));
doc.querySelectorAll = (sel) => byAttr[sel] || [];
vm.createContext(ctx);
const src = fs.readFileSync(path.join(UI, "main.js"), "utf8");
vm.runInContext(src, ctx, { filename: "main.js" });

const status = (over) => Object.assign({ persisted: false }, over);
const providersData = {
  active: [
    { id: "x", display_name: "X", category: "SECURITY", block_signature: "NULL_IP", enabled: true, is_builtin: false },
    { id: "q", display_name: "Q", category: "ADULT_CONTENT", block_signature: "NXDOMAIN_VS_BASELINE", enabled: false, is_builtin: true },
  ],
  available_presets: [{ id: "y", display_name: "Y", category: "ADS_TRACKERS" }, { id: "x", display_name: "X", category: "SECURITY" }],
  persisted: false, filtering_active: false, third_party_count: 3,
  category_states: [{ category: "SECURITY", state: "PARTIAL" }], master_switch_targets: [],
};
const logData = {
  entries: [{ timestamp_ms: 0, domain: "a.com", qtype: "A", decision: "BLOCKED", decision_source: "CCTLD_BLOCK", latency_ms: 5,
    voters: [{ provider_name: "quad9", status: { status: "ERROR", message: "x" } }, { provider_name: "z", status: { status: "ALLOW", ip_count: 2 } }],
    resolved_ip_country: "SE", geoip_country: "RU" }], truncated: true,
};
// T-279 / UX-3: 50 entries = 3 pages of LOG_PAGE_SIZE 20.
const bigLogData = { entries: Array.from({ length: 50 }, (_, i) => Object.assign({}, logData.entries[0], { domain: `d${i}.com`, timestamp_ms: i })), truncated: false };
const calls = [
  ["renderProtectionHero", `renderProtectionHero(heroPresentation("PROTECTED", {blocked: 3}))`],
  ["renderProtectionHeroCert", `renderProtectionHero(heroPresentation("CERT_NOT_TRUSTED", {blocked: 0}))`],
  ["renderProtectionHeroConsent", `renderProtectionHero(heroPresentation("CONSENT_REQUIRED", {blocked: 0}))`],
  ["renderConsentControl", `consentControl.dataset.rendered = ""; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "given" }))}); consentError = "x"; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "not_given", consent_storage: "withdrawal_unsaved" }))}); consentNotSaved = "consent.grantNotSaved"; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "not_given" }))}); consentNotSaved = null; consentError = null`],
  ["renderProtectionHeroDegraded", `renderProtectionHero(heroPresentation("FILTERS_DEGRADED", {blocked: 0}))`],
  ["renderLastQuery", `renderLastQuery(null); renderLastQuery(Date.now() - 20e3); renderLastQuery(Date.now() - 7 * 60e3); renderLastQuery(Date.now() - 5 * 3600e3); renderLastQuery(Date.now() - 3 * 86400e3)`],
  ["renderStartupTask", `renderStartupTask("DISABLED"); renderStartupTask("DISABLED_BY_POLICY"); renderStartupTask("ENABLED")`],
  ["renderTimeoutConfig", `renderTimeoutConfig(${JSON.stringify(status({ timeout_mode: "fail_open", serve_baseline_when_filters_unreachable: false }))})`],
  ["renderPlainDns", `buildPlainDnsHeading(); ${[{"ns": "false", "err": "null", "pd": {"enabled": false, "state": "OFF", "bind_failure": null, "udp_dropped": 0, "listening_on": []}}, {"ns": "true", "err": "\"e\"", "pd": {"enabled": true, "state": "LISTENING", "bind_failure": null, "udp_dropped": 3, "listening_on": ["127.0.0.1:53", "[::1]:53"]}}, {"ns": "false", "err": "null", "pd": {"enabled": true, "state": "BIND_FAILED", "bind_failure": "PORT_IN_USE", "udp_dropped": 0, "listening_on": []}}, {"ns": "false", "err": "null", "pd": {"enabled": true, "state": "BIND_FAILED", "bind_failure": "PERMISSION_DENIED", "udp_dropped": 0, "listening_on": []}}, {"ns": "false", "err": "null", "pd": {"enabled": true, "state": "BIND_FAILED", "bind_failure": "OTHER", "udp_dropped": 0, "listening_on": []}}].map((v) => `plainDnsNotSaved = ${v.ns}; plainDnsError = ${v.err}; renderPlainDns(${JSON.stringify(status({ plain_dns: v.pd }))});`).join(" ")} plainDnsNotSaved = false; plainDnsError = null`],
  ["plainDnsNotes", `lastStatus = ${JSON.stringify(status({ plain_dns: { enabled: true, state: "LISTENING" } }))}; renderProtectionHero(heroPresentation("SERVICE_UNREACHABLE")); renderProtectionHero(heroPresentation("WATCHDOG_GAVE_UP")); renderProtectionHero(heroPresentation("PLAIN_DNS_BIND_FAILED", {blocked: 0})); consentControl.dataset.rendered = ""; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "given" }))}); lastStatus = null`],
  ["renderOverrides", `renderOverrides(${JSON.stringify({ allowlist: [{ domain: "a.com", is_wildcard: false }], blocklist: [{ domain: "a.com", is_wildcard: true }], conflicts: ["a.com"], persisted: false })})`],
  ["renderCacheConfig", `renderCacheConfig(${JSON.stringify({ clamp_min_secs: 1, clamp_max_secs: 2, block_verdict_ttl_secs: 3, stale_grace_secs: 4, max_capacity: 5, persisted: false })})`],
  ["renderJobs", `jobsOutcome = null; renderJobs({"jobs": [{"id": "REACHABILITY_PROBER", "schedule": {"kind": "ADAPTIVE", "idle_secs": 120, "recheck_secs": 3}, "only_when": null, "editable": {"min_secs": 60, "max_secs": 300, "default_secs": 60, "choices": [60, 120, 300]}}, {"id": "GEOIP_UPDATER", "schedule": {"kind": "EVERY", "secs": 172800}, "only_when": null, "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "TOPN_UPDATER", "schedule": {"kind": "EVERY", "secs": 86400}, "only_when": "RATING_FILTER", "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "QUERY_LOG_PERSISTER", "schedule": {"kind": "EVERY", "secs": 45}, "only_when": "QUERY_LOG_PERSIST", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "PERSONAL_ZONE_TASK", "schedule": {"kind": "EVERY", "secs": 60}, "only_when": "PERSONAL_ZONE", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "HEARTBEAT_PIPE", "schedule": {"kind": "ON_DEMAND"}, "only_when": null}, {"id": "SERVICE_TO_WATCHER_WATCHDOG", "schedule": {"kind": "EVERY", "secs": 5}, "only_when": null}, {"id": "STATUS_SAMPLER", "schedule": {"kind": "EVERY", "secs": 1}, "only_when": null}, {"id": "NEW_JOB_X", "schedule": {"kind": "CRON", "at": "x"}, "only_when": "NEW_FEATURE"}], "other_processes": {"watcher_secs": 5, "tray_secs": 2}}); jobsOutcome = { notPersisted: true }; renderJobs({"jobs": [{"id": "REACHABILITY_PROBER", "schedule": {"kind": "ADAPTIVE", "idle_secs": 120, "recheck_secs": 3}, "only_when": null, "editable": {"min_secs": 60, "max_secs": 300, "default_secs": 60, "choices": [60, 120, 300]}}, {"id": "GEOIP_UPDATER", "schedule": {"kind": "EVERY", "secs": 172800}, "only_when": null, "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "TOPN_UPDATER", "schedule": {"kind": "EVERY", "secs": 86400}, "only_when": "RATING_FILTER", "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "QUERY_LOG_PERSISTER", "schedule": {"kind": "EVERY", "secs": 45}, "only_when": "QUERY_LOG_PERSIST", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "PERSONAL_ZONE_TASK", "schedule": {"kind": "EVERY", "secs": 60}, "only_when": "PERSONAL_ZONE", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "HEARTBEAT_PIPE", "schedule": {"kind": "ON_DEMAND"}, "only_when": null}, {"id": "SERVICE_TO_WATCHER_WATCHDOG", "schedule": {"kind": "EVERY", "secs": 5}, "only_when": null}, {"id": "STATUS_SAMPLER", "schedule": {"kind": "EVERY", "secs": 1}, "only_when": null}, {"id": "NEW_JOB_X", "schedule": {"kind": "CRON", "at": "x"}, "only_when": "NEW_FEATURE"}], "other_processes": {"watcher_secs": 5, "tray_secs": 2}}); jobsOutcome = { error: new Error("x") }; renderJobs({"jobs": [{"id": "REACHABILITY_PROBER", "schedule": {"kind": "ADAPTIVE", "idle_secs": 120, "recheck_secs": 3}, "only_when": null, "editable": {"min_secs": 60, "max_secs": 300, "default_secs": 60, "choices": [60, 120, 300]}}, {"id": "GEOIP_UPDATER", "schedule": {"kind": "EVERY", "secs": 172800}, "only_when": null, "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "TOPN_UPDATER", "schedule": {"kind": "EVERY", "secs": 86400}, "only_when": "RATING_FILTER", "editable": {"min_secs": 86400, "max_secs": 604800, "default_secs": 86400, "choices": [86400, 172800, 259200, 604800]}}, {"id": "QUERY_LOG_PERSISTER", "schedule": {"kind": "EVERY", "secs": 45}, "only_when": "QUERY_LOG_PERSIST", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "PERSONAL_ZONE_TASK", "schedule": {"kind": "EVERY", "secs": 60}, "only_when": "PERSONAL_ZONE", "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}, {"id": "HEARTBEAT_PIPE", "schedule": {"kind": "ON_DEMAND"}, "only_when": null}, {"id": "SERVICE_TO_WATCHER_WATCHDOG", "schedule": {"kind": "EVERY", "secs": 5}, "only_when": null}, {"id": "STATUS_SAMPLER", "schedule": {"kind": "EVERY", "secs": 1}, "only_when": null}, {"id": "NEW_JOB_X", "schedule": {"kind": "CRON", "at": "x"}, "only_when": "NEW_FEATURE"}], "other_processes": {"watcher_secs": 5, "tray_secs": 2}}); jobsOutcome = null; renderJobs({"jobs": [{"id": "GEOIP_UPDATER", "schedule": {"kind": "EVERY", "secs": 86400}, "only_when": null}]}); renderJobs({ jobs: [] }); renderJobs({}); [1, 2, 7, 21].forEach((n) => jobEvery(n * 86400))`],
  ["renderCctldBlock", `renderCctldBlock(${JSON.stringify(status({ cctld_block: { blocked_codes: ["ru", "su", "zz"] } }))})`],
  ["renderGeoip", `renderGeoip(${JSON.stringify({ database_loaded: true, database_built_at_ms: 1700000000000, database_source: "USER_COUNTRY", blocked_countries: ["SE"], persisted: false })})`],
  ["renderGeoipNoDb", `renderGeoip(${JSON.stringify({ database_loaded: false, blocked_countries: [], persisted: true })})`],
  ["renderMaxmind", `renderMaxmind(${JSON.stringify({ configured: true, account_id: "1", persisted: false, refresh_health: "AUTH_REJECTED", check: "REJECTED" })})`],
  ["renderProviders", `renderProviders(${JSON.stringify(providersData)})`],
  ["actionErrors", `configApplyError = () => t("timeoutConfig.applyFailedTemplate", { message: "x" }); providersActionError = () => t("providers.changeFailedTemplate", { message: "x" }); filterControlsActionError = () => t("filterControls.categoriesFailedTemplate", { list: t("filterControls.category.security.name") }); renderTimeoutConfig(${JSON.stringify(status({ timeout_mode: "degraded", serve_baseline_when_filters_unreachable: true }))}); renderProviders(${JSON.stringify(providersData)}); configApplyError = null; providersActionError = null; filterControlsActionError = null`],
  ["buildLogFilterRow+renderLog", `buildLogFilterRow(); renderLog(${JSON.stringify(logData)})`],
  ["logRetention", `["OFF", "ACTIVE", "FAILED", "LEFTOVER"].forEach((disk) => { logRetentionPrompt = null; renderLogRetention(${JSON.stringify(status({ query_log_retention: "7d", encrypted_persistence: { query_log: true } }))}); lastLogPolicy.disk = disk; renderLogRetention(); }); lastLogPolicy = { retention: "3d", persist: false, disk: "OFF" }; renderLogRetention(); ["disk", "erase", "shrink", "leftover"].forEach((k) => showLogRetentionPrompt(k, "24h")); logRetentionPrompt = null; lastLogPolicy = { retention: "24h", persist: true, disk: "ACTIVE" }; renderLogRetention(); lastLogPolicy = { retention: "30d", persist: true, disk: "ACTIVE" }; chooseLogRetention("3d"); logRetentionPrompt = null; logRetentionError = "x"; renderLogRetention(); logRetentionError = null`],
  ["logOlderPager", `logPage = 0; renderLog(${JSON.stringify(Object.assign({}, bigLogData, { truncated: true }))}); logPage = 2; renderLogPage(document.createElement("div")); logPage = 0; logHasOlder = false`],
  ["logPagerAndLiveMarker", `pushLive = true; renderLogLiveMarker(); logPage = 1; renderLog(${JSON.stringify(bigLogData)}); pushLive = false; logPage = 0; renderLogLiveMarker()`],
  ["renderRatingFilterOff", `renderRatingFilter(${JSON.stringify(status({ rating_filter: { enabled: false, active: false, lists: ["ua", "gov-pl", "xx"], available_lists: ["ua", "us", "de", "pl", "gb", "global", "gov-ua", "gov-us", "gov-pl", "gov-gb", "edu"], loaded: [{ list: "ua", domains: 5 }, { list: "gov-pl", domains: 1 }], suggested_list: "gb", personal_zone_enabled: false } }))})`],
  ["renderRatingFilterOn", `renderRatingFilter(${JSON.stringify(status({ rating_filter: { enabled: true, active: false, lists: ["ua"], available_lists: ["ua", "global", "edu"], loaded: [], suggested_list: null, personal_zone_enabled: false } }))})`],
  ["renderRatingFilterBadge", `renderRatingFilterBadge({enabled: true, active: false})`],
  ["renderBlocklistBundles", `renderBlocklistBundles(${JSON.stringify(status({ blocklist_bundles: { enabled: true, active: true, sources: null, available_sources: ["hagezi-multi-pro", "hagezi-nrd", "hagezi-dga", "old-x"], loaded: [{ id: "hagezi-multi-pro", last_updated: Date.now() - 5 * 3600e3, last_error: null }, { id: "old-x", last_updated: Date.now() - 50 * 3600e3, last_error: null }] } }))})`],
  ["renderBlocklistBundlesInactive", `renderBlocklistBundles(${JSON.stringify(status({ blocklist_bundles: { enabled: true, active: false, sources: ["hagezi-tif"], available_sources: ["hagezi-tif"], loaded: [] } }))})`],
  ["renderRemoveAllResult", `renderRemoveAllResult({ outcome: "REQUESTED" }); renderRemoveAllResult({ outcome: "TRAY_NOT_RUNNING" })`],
  // T-314: one row per (name, cause) pair en.json words, each result kind, and every notice.
  ["renderSelftest", `selftestChecks = ${JSON.stringify(Object.keys(dicts.en).filter((k) => k.startsWith("selftest.advice.")).map((k, i) => { const [, , name, cause] = k.split("."); return { name, cause, result: ["ok", "fail", "warn", "skip", "info"][i % 5], detail: "d" }; }))}; for (const notice of [null, () => [t("selftest.busy"), "notice warn"], () => [t("selftest.tooSoon", { seconds: "30" }), "notice warn"], () => [t("error.generic", { message: "x" }), "error-panel"]]) { selftestNotice = notice; selftestRunning = !notice; syncSelftest(); } lastStatus = { edition: "SERVER" }; syncSelftest(); lastStatus = null; selftestChecks = null; selftestNotice = null; selftestRunning = false; syncSelftest()`],
  ["errors", `renderError(new Error("boom")); renderOverridesError(new Error("boom")); renderCacheConfigError(new Error("boom")); renderJobsError(new Error("boom")); renderCctldBlockError(new Error("boom")); renderGeoipError(new Error("boom")); renderMaxmindError(new Error("boom")); renderLogError(new Error("boom")); renderProvidersError(new Error("boom")); renderRatingFilterError(new Error("boom")); renderBlocklistBundlesError(new Error("boom")); renderRemoveAllError(new Error("boom"));`],
  ["plurals", `[0,1,2,3,5,11,21,100].forEach((n) => { tPlural("filterControls.fanoutPartiesClause", n); tPlural("filterControls.fanoutChecksClause", n); tPlural("blocklist.activeCount", n); tPlural("blocklist.updated.hours", n); tPlural("blocklist.updated.days", n); tPlural("zoneDomainCount", n); tPlural("jobs.every.days", n); })`],
  ["applyStatic", `applyStaticTranslations()`],
  ["relTime", `blocklistRelativeTime(Date.now()); blocklistRelativeTime(Date.now()-3*3600e3); blocklistRelativeTime(Date.now()-72*3600e3)`],
  ["zones", `["ua","us","global","edu","gov-ua","gov-gb","zz","weird-x","gov-abc","gov-","gov-1","ABC","gov-UA"].forEach(ratingFilterZoneLabel)`],
  ["cctldSu", `cctldLabel("su"); cctldLabel("ru")`],
  // T-305 batch 5b: the sign-in dialog in each of its forms, the session notice.
  ["signInDialogs", `["LOGIN_REQUIRED", "WRONG_PASSWORD", "NO_PASSWORD", "PASSWORD_FILE_INVALID", "SETUP_LINK_INVALID"].forEach((reason) => showSignInDialog({ reason, hostname: "srv" }, () => {})); setupToken = "t"; showSignInDialog({ reason: "NO_PASSWORD", hostname: null }, () => {}); setupToken = null; ["TOO_SHORT", "TOO_LONG", "COMMON", "OTHER"].forEach(passwordProblemText); t("signIn.wait", { secs: "3" })`],
  ["sessionNotice", `currentSession = { token: "x", idleMs: 900e3, endsAt: Date.now() + 8 * 3600e3, lastWrite: Date.now() - 14 * 60e3 }; renderSessionControls(); currentSession.endsAt = Date.now() + 60e3; renderSessionControls(); currentSession = null; renderSessionControls()`],
  ["serverEditionTexts", `lastStatus = { edition: "SERVER" }; renderProtectionHero(heroPresentation("SERVICE_UNREACHABLE")); errorMessage(new TypeError("Failed to fetch")); lastStatus = null`],
  // T-324: the server's network card, without and with a [lan] table.
  ["lanCard", `lastStatus = { edition: "SERVER" }; renderLan({ plain_dns: null }); renderLan({ plain_dns: { lan: { listening_on: ["192.168.1.10:53", "[fd00::1]:53"], allow_from: ["192.168.1.0/24"], acl_dropped: 3, rate_limited: 0, udp_dropped: 1, doh_port: 443, dot_port: 853, lan_cert_sha256: "AB:CD", lan_cert_expires_unix: 1900000000 } } }); lastStatus = null`],
];

const RAW_KEY = /^(hero|consent|startupTask|error|app|warning|common|timeoutConfig|overrides|cacheConfig|cctldBlock|geoip|maxmind|log|providers|filterControls|browserSetup|advanced|danger|rating|blocklist|footer|fieldHelp|localeSwitcher|signIn|session|access|selftest|jobs|lan)\.[A-Za-z0-9.]+$/;
const TOKEN = /\{[A-Za-z_][A-Za-z0-9_]*\}/;
let failures = 0;
// Wave 25 (T-285): the project-site link in the footer opens a new tab, so it must carry noopener.
if (!/<a href="https:\/\/user137\.github\.io\/dns-quorum-filter\/" target="_blank" rel="noopener noreferrer">/.test(html)) {
  failures++;
  console.log("footer: project-site link missing or without rel=\"noopener noreferrer\"");
}
// Text or HTML written into an element replaces its children: no element main.js writes that
// way may hold an element main.js looks up by id (#app-title once held #app-edition, so
// every status render threw and the hero said the service was down; the Proxy DOM above
// cannot see it).
{
  const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
  const open = [];
  const innerIds = {};
  for (const m of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<(\/?)([a-zA-Z][\w-]*)([^>]*)>/g)) {
    const tag = m[2].toLowerCase();
    if (m[1]) { while (open.length && open.pop().tag !== tag); continue; }
    const id = (m[3].match(/\bid="([^"]+)"/) || [])[1];
    if (id) for (const outer of open) if (outer.id) (innerIds[outer.id] = innerIds[outer.id] || []).push(id);
    if (!VOID.has(tag) && !m[3].endsWith("/")) open.push({ tag, id });
  }
  const looked = new Set([...src.matchAll(/getElementById\("([^"]+)"\)/g)].map((m) => m[1]));
  const varOf = {};
  // Top-level handles only: a function-local `line` names a different element in each function.
  for (const m of src.matchAll(/^(?:const|let)\s+(\w+)\s*=\s*document\.getElementById\("([^"]+)"\)/gm)) varOf[m[2]] = m[1];
  for (const [outer, inner] of Object.entries(innerIds)) {
    const lost = inner.filter((id) => looked.has(id));
    if (!lost.length) continue;
    const targets = [`getElementById\\("${outer}"\\)\\??`].concat(varOf[outer] ? [`\\b${varOf[outer]}`] : []);
    if (targets.some((t) => new RegExp(`${t}\\.(textContent|innerHTML)\\s*=(?!=)|${t}\\.replaceChildren\\(`).test(src))) {
      failures++;
      console.log(`#${outer}: main.js overwrites its content, which holds #${lost.join(", #")}`);
    }
  }
}
// T-302: Firefox judges the page language from the text it parses, before main.js loads a
// dictionary, so every word of markup text must be one the server renders in the served language
// (data-i18n*, admin_ui::localize_page) or main.js fills by id; the fallback itself is English
// (en.json, asserted in admin_ui.rs). Left alone: proper names and codes - <code>, <title>, the
// browser picker's names, the brand line.
{
  const filled = new Set([...src.matchAll(/getElementById\("([^"]+)"\)/g)].map((m) => m[1]));
  for (const m of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<([a-z][\w-]*)(\s[^>]*)?>([^<]*\p{L}{2}[^<]*)/gu)) {
    const attrs = m[2] || "";
    const id = (attrs.match(/\bid="([^"]+)"/) || [])[1];
    const text = m[3].trim();
    if (/[\u0400-\u04ff]/.test(text)) {
      failures++;
      console.log(`index.html: Cyrillic fallback text <${m[1]}${attrs}>${text.slice(0, 40)}`);
      continue;
    }
    if (["a", "code", "title"].includes(m[1]) || /data-i18n|data-browser=/.test(attrs) ||
        (id && filled.has(id)) || text.startsWith("DNS Quorum Filter")) continue;
    failures++;
    console.log(`index.html: untranslated static text <${m[1]}${attrs}>${text.slice(0, 40)}`);
  }
}
for (const loc of Object.keys(dicts).sort()) {
  vm.runInContext(`DICT = __dict; CURRENT_LOCALE = ${JSON.stringify(loc)}; regionNamesCacheLocale = null;`, Object.assign(ctx, { __dict: dicts[loc] }));
  for (const [name, code] of calls) {
    assigned.length = 0;
    created.length = 0;
    try {
      const r = vm.runInContext(code, ctx);
      if (r && typeof r.then === "function") { /* not awaited: sync smoke only */ }
    } catch (e) {
      failures++;
      console.log(`[${loc}] ${name}: THREW ${e && e.message}`);
      continue;
    }
    if (loc === "en") {
      for (const rec of created) {
        for (const problem of fieldA11yProblems(rec)) {
          failures++;
          console.log(`[a11y] ${name}: <${rec.tag}${rec.props.type ? ` type=${rec.props.type}` : ""}> ${problem}`);
        }
      }
    }
    if (name === "applyStatic") {
      const geo = assigned.find(([w]) => w.includes("footer.geoipAttribution"));
      const crux = assigned.find(([w]) => w.includes("footer.cruxAttribution"));
      const need = [[geo, ['href="https://db-ip.com"', ">IP Geolocation by DB-IP</a>", 'https://creativecommons.org/licenses/by/4.0/', "https://github.com/sapics/ip-location-db", "https://www.maxmind.com"]],
        [crux, ['https://developer.chrome.com/docs/crux/', "https://publicsuffix.org/", "https://mozilla.org/MPL/2.0/", "https://creativecommons.org/licenses/by/4.0/"]]];
      for (const [hit, needles] of need) {
        if (!hit) { failures++; console.log(`[${loc}] applyStatic: footer element never assigned`); continue; }
        for (const n of needles) if (!hit[1].includes(n)) { failures++; console.log(`[${loc}] applyStatic: footer missing ${n}`); }
      }
      if (assigned.length < 20) { failures++; console.log(`[${loc}] applyStatic assigned only ${assigned.length} static nodes`); }
    }
    for (const [where, val] of assigned) {
      const v = val.trim();
      if (RAW_KEY.test(v)) { failures++; console.log(`[${loc}] ${name}: raw key echoed at ${where}: ${v}`); }
      else if (TOKEN.test(v) && !/^\{n\}$/.test(v)) { failures++; console.log(`[${loc}] ${name}: unsubstituted token at ${where}: ${v.slice(0, 90)}`); }
    }
  }
}
// QA pass (rows B-*-SB): every server-supplied string carries an HTML payload;
// it may reach the DOM only as text, never through an HTML-parsing sink.
// renderCctldBlock is left out: its only server strings are validated 2-letter
// codes (validate_cctld_codes), fed to Intl.DisplayNames, which rejects anything else.
const XSS = `<img src=x onerror=qaXss()>`;
const xssDeep = (v) => typeof v === "string" ? v + XSS
  : Array.isArray(v) ? v.map(xssDeep)
  : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, xssDeep(x)])) : v;
const HTML_SINK = /\.(innerHTML|outerHTML)$|\.insertAdjacentHTML\(\)$|\.write\(\)$/;
const xssCalls = [
  ["renderOverrides", { allowlist: [{ domain: "a.com", is_wildcard: false }], blocklist: [{ domain: "b.com", is_wildcard: true }], conflicts: ["a.com"], persisted: false }],
  ["renderProviders", providersData],
  ["renderLog", logData],
  ["renderMaxmind", { configured: true, account_id: "1", persisted: false, refresh_health: "OK", check: "OK" }],
  ["renderGeoip", { database_loaded: true, database_built_at_ms: 1700000000000, database_source: "USER_COUNTRY", blocked_countries: ["SE"], persisted: false }],
  ["renderRatingFilter", status({ rating_filter: { enabled: true, active: true, lists: ["ua"], available_lists: ["ua"], loaded: [{ list: "ua", domains: 5 }], suggested_list: "ua", personal_zone_enabled: false } })],
  ["renderBlocklistBundles", status({ blocklist_bundles: { enabled: true, active: true, sources: null, available_sources: ["hagezi-tif"], loaded: [{ id: "hagezi-tif", last_updated: Date.now(), last_error: "e" }] } })],
  ["renderTimeoutConfig", status({ timeout_mode: "fail_open", serve_baseline_when_filters_unreachable: false })],
];
vm.runInContext(`DICT = __dict; CURRENT_LOCALE = "uk";`, Object.assign(ctx, { __dict: dicts.uk }));
for (const [fn, data] of xssCalls) {
  assigned.length = 0;
  try {
    vm.runInContext(`${fn}(${JSON.stringify(xssDeep(data))})`, ctx);
  } catch (e) {
    failures++;
    console.log(`[xss] ${fn}: THREW ${e && e.message}`);
    continue;
  }
  for (const [where, val] of assigned) {
    if (HTML_SINK.test(where) && val.includes(XSS)) { failures++; console.log(`[xss] ${fn}: payload reached ${where}`); }
  }
  if (!assigned.some(([, val]) => val.includes(XSS)) && fn !== "renderTimeoutConfig") {
    failures++;
    console.log(`[xss] ${fn}: payload never rendered at all - the probe stopped observing`);
  }
}
// Blocklist ages: a source refreshes once a day and pushes nothing in
// between, so a row's "updated N h ago" must be worked out again by a page
// timer, not frozen at render time until the page is reloaded.
{
  vm.runInContext(`DICT = __dict; CURRENT_LOCALE = "en";`, Object.assign(ctx, { __dict: dicts.en }));
  created.length = 0;
  const updatedAt = Date.now() - 5 * 3600e3;
  vm.runInContext(`renderBlocklistBundles(${JSON.stringify(status({ blocklist_bundles: { enabled: true, active: true, sources: null, available_sources: ["hagezi-tif"], loaded: [{ id: "hagezi-tif", last_updated: updatedAt, last_error: null }] } }))})`, ctx);
  if (!created.some((r) => r.dataset.updatedMs === String(updatedAt))) {
    failures++;
    console.log("[ages] the updated-at row does not carry its absolute time");
  }
  const aged = { dataset: { updatedMs: String(Date.now() - 3 * 3600e3) }, textContent: "frozen" };
  const body = vm.runInContext("blocklistBundlesBody", ctx);
  body.contains = () => false; // idle card: no focused field inside it
  body.querySelectorAll = (sel) => (sel === ".meta[data-updated-ms]" ? [aged] : []);
  intervals.forEach((fn) => fn());
  const want = vm.runInContext(`blocklistRelativeTime(${aged.dataset.updatedMs})`, ctx);
  if (aged.textContent !== want) {
    failures++;
    console.log(`[ages] the page timer left the age at "${aged.textContent}", want "${want}"`);
  }
}
// T-258/T-260: the picker shows exactly one browser's steps plus the matching
// verify paragraph, and a manual pick survives the async Brave refinement.
(async () => {
  const byId = {};
  doc.getElementById = (id) => (byId[id] = byId[id] || { id, hidden: true, textContent: "" });
  const pickers = ["chrome", "edge", "firefox", "brave", "opera", "vivaldi"].map((b) => ({ dataset: { browser: b }, attrs: {}, setAttribute(a, v) { this.attrs[a] = v; } }));
  doc.querySelectorAll = (sel) => (sel === "[data-browser]" ? pickers : byAttr[sel] || []);
  const families = ["chrome", "edge", "brave", "opera", "vivaldi", "firefox", "other"];
  const check = (want, label) => {
    const shown = families.filter((f) => byId[`browser-steps-${f}`] && !byId[`browser-steps-${f}`].hidden);
    if (shown.join() !== want) { failures++; console.log(`[browser] ${label}: shown [${shown}] want [${want}]`); }
    const ff = want === "firefox";
    if (byId["browser-verify-firefox"].hidden === ff || byId["browser-verify-chromium"].hidden !== ff) { failures++; console.log(`[browser] ${label}: wrong verify paragraph`); }
    const pressed = pickers.filter((p) => p.attrs["aria-pressed"] === "true").map((p) => p.dataset.browser);
    if (pressed.join() !== (want === "other" ? "" : want)) { failures++; console.log(`[browser] ${label}: aria-pressed [${pressed}]`); }
    const text = byId["browser-detected"].textContent;
    if (!text || RAW_KEY.test(text) || TOKEN.test(text)) { failures++; console.log(`[browser] ${label}: bad label ${text}`); }
  };
  vm.runInContext(`DICT = __dict; CURRENT_LOCALE = "en";`, Object.assign(ctx, { __dict: dicts.en }));
  for (const f of families) { vm.runInContext(`applyBrowserFamily(${JSON.stringify(f)})`, ctx); check(f, `apply ${f}`); }
  let release;
  ctx.navigator.brave = { isBrave: () => new Promise((r) => { release = r; }) };
  const pending = vm.runInContext(`revealBrowserSteps()`, ctx);
  check("chrome", "UA chrome before isBrave resolves");
  vm.runInContext(`pickBrowserFamily("vivaldi")`, ctx);
  release(true);
  await pending;
  check("vivaldi", "manual pick vs late isBrave");

  // T-286: the no-consent hero carries the grant button, and the consent row
  // offers withdrawal only while consent is given.
  {
    const consentHero = vm.runInContext(`heroPresentation("CONSENT_REQUIRED", {blocked: 0})`, ctx);
    if (consentHero.action !== "grant-consent" || consentHero.cls !== "is-warn") { failures++; console.log(`[consent] hero: ${JSON.stringify(consentHero)}`); }
    const withdraws = () => created.filter((r) => r.props.id === "consent-withdraw").length;
    const before = withdraws();
    vm.runInContext(`consentControl.dataset.rendered = ""; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "given" }))})`, ctx);
    if (withdraws() !== before + 1) { failures++; console.log("[consent] no withdraw button while consent is given"); }
    vm.runInContext(`renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "not_given" }))})`, ctx);
    if (withdraws() !== before + 1) { failures++; console.log("[consent] withdraw button shown without consent"); }
    const retries = () => created.filter((r) => r.props.id === "consent-withdraw-retry").length;
    const r0 = retries();
    vm.runInContext(`renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "not_given", consent_storage: "withdrawal_unsaved" }))})`, ctx);
    if (retries() !== r0 + 1) { failures++; console.log("[consent] no retry for an unsaved withdrawal"); }

    // T-305 3c (VM): port 53 switched on after the consent row was built must
    // still add its sentence to the withdraw confirm.
    vm.runInContext(`lastStatus = null; consentControl.dataset.rendered = ""; renderConsentControl(${JSON.stringify(status({ domain_sharing_consent: "given" }))})`, ctx);
    const withdraw = created.filter((r) => r.props.id === "consent-withdraw").pop();
    const notices = created.filter((r) => r.tag === "div" && r.props.className === "notice warn");
    const notice = notices[notices.length - 1];
    vm.runInContext(`lastStatus = ${JSON.stringify(status({ plain_dns: { enabled: true, state: "LISTENING" } }))}`, ctx);
    withdraw.listeners.click[0]();
    if (!String(notice.props.textContent).includes(dicts.en["plainDns.consentNote"])) { failures++; console.log(`[consent] port-53 sentence missing: ${notice.props.textContent}`); }
    vm.runInContext(`lastStatus = null`, ctx);
  }

  // UX-3: the setup card folds once a browser has queried, stays folded when
  // the log empties, and the user's own unfold wins.
  {
    byId["browser-setup-unfold"] = { id: "browser-setup-unfold", attrs: {}, setAttribute(a, v) { this.attrs[a] = v; }, textContent: "" };
    doc.getElementById("browser-setup-connected").hidden = true;
    doc.getElementById("browser-setup-content").hidden = false;
    const setupFocus = { inside: false };
    byId["browser-setup-content"].contains = () => setupFocus.inside;
    const fold = (label, wantFolded, wantLine) => {
      const content = byId["browser-setup-content"];
      const line = byId["browser-setup-connected"];
      if (content.hidden !== wantFolded || line.hidden === wantLine) { failures++; console.log(`[fold] ${label}: folded=${content.hidden} line=${!line.hidden}`); }
    };
    const heroLine = vm.runInContext("heroLastQuery", ctx);
    heroLine.classList = { on: false, toggle(_c, v) { this.on = v; } };
    vm.runInContext("browserSeenConnected = false; browserSetupUserFolded = null; renderLastQuery(null)", ctx);
    fold("no query yet", false, false);
    if (!heroLine.classList.on) { failures++; console.log("[fold] no-query subline is not a warning"); }
    setupFocus.inside = true;
    vm.runInContext("renderLastQuery(Date.now())", ctx);
    fold("first query while the user is in the card", false, false);
    setupFocus.inside = false;
    vm.runInContext("renderLastQuery(Date.now())", ctx);
    fold("after a query", true, true);
    vm.runInContext("renderLastQuery(null)", ctx);
    fold("log emptied again", true, true);
    vm.runInContext("browserSetupUserFolded = false; syncBrowserSetupFold()", ctx);
    fold("user unfolded", false, true);
    // T-321: under a "certificate not installed" hero the connected line says
    // other browsers can't connect, and the hero's "last query" line hides.
    vm.runInContext("heroCertMissing = true; syncBrowserSetupFold(); renderLastQuery(Date.now())", ctx);
    if (doc.getElementById("browser-setup-connected-text").textContent !== dicts.en["browserSetup.connectedNoCert"]) { failures++; console.log("[fold] cert-missing connected line"); }
    if (!heroLine.hidden) { failures++; console.log("[fold] last-query line shown under the certificate hero"); }
    vm.runInContext("heroCertMissing = false; syncBrowserSetupFold(); renderLastQuery(Date.now())", ctx);
    if (doc.getElementById("browser-setup-connected-text").textContent !== dicts.en["browserSetup.connected"]) { failures++; console.log("[fold] connected line after the certificate is back"); }
    if (heroLine.hidden) { failures++; console.log("[fold] last-query line hidden with a trusted certificate"); }
    vm.runInContext("browserSetupUserFolded = null; browserSeenConnected = false", ctx);
  }

  // T-324: a listener's host keeps its IPv6 brackets (for the DoH/DoT lines)
  // and loses only the port.
  for (const [input, want] of [["192.168.1.10:53", "192.168.1.10"], ["[fd00::1]:53", "[fd00::1]"]]) {
    const got = vm.runInContext(`lanHost(${JSON.stringify(input)})`, ctx);
    if (got !== want) { failures++; console.log(`[lan] lanHost(${input}) = ${got}`); }
  }

  // T-277 / T-248: a background re-render (locale switch, server push) keeps
  // what the user typed and opened, and waits while the card is in use. A
  // user-action render (any mode other than BACKGROUND) is never held back.
  const FIELDS = ["input", "select", "textarea"];
  const fel = (tag, props) => Object.assign({ tag, tagName: tag.toUpperCase(), dataset: {}, hidden: false, value: "", open: false, textContent: "", getAttribute() { return null; }, matches(sel) { return sel.split(",").map((s) => s.trim()).includes(this.tag); } }, props);
  const card = (kids) => ({
    kids, listeners: {},
    contains(el) { return this.kids.includes(el); },
    querySelectorAll(sel) {
      if (sel === "[data-pending]") return this.kids.filter((k) => "pending" in k.dataset);
      if (sel === "details[data-state-key]") return this.kids.filter((k) => k.tag === "details" && k.dataset.stateKey);
      if (sel === "input, select, textarea") return this.kids.filter((k) => FIELDS.includes(k.tag));
      throw new Error(`fake card: unexpected selector ${sel}`);
    },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    fire(type, event) { (this.listeners[type] || []).forEach((fn) => fn(event || {})); },
  });
  const guard = (label, ok) => { if (!ok) { failures++; console.log(`[guard] ${label}`); } };
  ctx.setTimeout = (fn) => { fn(); return 0; };
  let focused = true;
  doc.hasFocus = () => focused;
  doc.activeElement = null;
  const freshOverrides = () => [fel("input", { name: "override-pattern" }), fel("select", { name: "override-list", value: "allowlist", options: [{ value: "allowlist" }, { value: "blocklist" }] }), fel("details", { dataset: { stateKey: "help:overrides" } })];

  // Happy: typed text, a changed select and an open "?" survive a re-render.
  let c = card([fel("input", { name: "override-pattern", value: "foo.com" }), fel("select", { name: "override-list", value: "blocklist" }), fel("details", { open: true, dataset: { stateKey: "help:overrides" } })]);
  vm.runInContext("watchCard", ctx)(c);
  c.fire("input", { target: c.kids[0] });
  c.fire("input", { target: c.kids[1] });
  vm.runInContext("renderInBackground", ctx)(c, () => { c.kids = freshOverrides(); }, () => {});
  guard("typed text lost on background render", c.kids[0].value === "foo.com");
  guard("changed select lost on background render", c.kids[1].value === "blocklist");
  guard("open help closed by background render", c.kids[2].open === true);

  // Misuse: a field the user never touched takes the new server value, a
  // carried select value that no longer exists as an option is not forced in.
  c = card([fel("input", { name: "max-capacity", value: "5" }), fel("select", { name: "override-list", value: "gone", dataset: { edited: "1" } })]);
  vm.runInContext("renderInBackground", ctx)(c, () => { c.kids = [fel("input", { name: "max-capacity", value: "7" }), fel("select", { name: "override-list", value: "allowlist", options: [{ value: "allowlist" }] })]; }, () => {});
  guard("untouched field resurrected a stale value", c.kids[0].value === "7");
  guard("carried a select value with no matching option", c.kids[1].value === "allowlist");

  // Busy by focus: held back, then run once focus leaves the card.
  let renders = 0;
  let refetches = 0;
  c = card(freshOverrides());
  vm.runInContext("watchCard", ctx)(c);
  doc.activeElement = c.kids[0];
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => { refetches++; });
  guard("rendered under a focused field", renders === 0);
  c.fire("focusout");
  guard("deferred render ran while focus was still in the card", refetches === 0);
  doc.activeElement = null;
  c.fire("focusout");
  guard("deferred render never ran after focus left", refetches === 1);
  c.fire("focusout");
  guard("deferred render ran twice", refetches === 1);

  // Focus left on a checkbox (it saves on change) is not editing.
  const box = fel("input", { type: "checkbox", name: "provider-x" });
  c = card([box]);
  doc.activeElement = box;
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => {});
  guard("held back by focus on a checkbox", renders === 1);
  renders = 0;

  // A window in the background does not count as editing.
  focused = false;
  doc.activeElement = c.kids[0];
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => {});
  guard("held back while the window had no focus", renders === 1);
  focused = true;
  doc.activeElement = null;

  // Busy by visible unsaved state ([data-pending]): released by a click that hides it.
  const save = fel("button", { dataset: { pending: "" } });
  c = card([save]);
  vm.runInContext("watchCard", ctx)(c);
  refetches = 0;
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => { refetches++; });
  guard("rendered over unsaved picks", renders === 1);
  save.hidden = true;
  c.fire("click");
  guard("unsaved-state deferral never released", refetches === 1);

  // A user action (refreshX called from a click handler gets an Event) always renders.
  c = card(freshOverrides());
  doc.activeElement = c.kids[0];
  vm.runInContext("paint", ctx)(c, { type: "click" }, () => { renders++; }, () => {});
  guard("user-action render was held back", renders === 2);
  doc.activeElement = null;

  // UX-2: a render that rebuilds the focused control hands focus to its
  // successor (same key, same position), not to <body>.
  {
    const mk = (n) => fel("button", { textContent: "To allowlist", focus() { focusedNow = n; } });
    let focusedNow = null;
    let live = [mk(1), mk(2), mk(3)];
    const savedQsa = doc.querySelectorAll;
    const savedBody = doc.body;
    doc.querySelectorAll = (sel) => (sel.startsWith("button,") ? live : []);
    doc.body = { contains: (el) => live.includes(el) };
    doc.activeElement = live[1];
    vm.runInContext("keepFocus", ctx)(() => { live = [mk(1), mk(2), mk(3)]; });
    guard("focus not restored to the rebuilt 2nd button", focusedNow === 2);
    focusedNow = null;
    doc.activeElement = live[0];
    vm.runInContext("keepFocus", ctx)(() => {});
    guard("focus moved although the control survived", focusedNow === null);
    doc.querySelectorAll = savedQsa;
    doc.body = savedBody;
    doc.activeElement = null;
  }

  // UX-2: the hidden status node speaks a hero state change, not a new
  // count in the same state, and not the first render.
  {
    const node = vm.runInContext("heroAnnounce", ctx);
    const announce = vm.runInContext("announceHeroChange", ctx);
    vm.runInContext("lastHeroAnnounceKey = null", ctx);
    node.textContent = "";
    announce({ cls: "is-ok", state: "On", detail: "1 blocked" });
    guard("first hero render was announced", node.textContent === "");
    announce({ cls: "is-ok", state: "On", detail: "2 blocked" });
    guard("a count change in the same state was announced", node.textContent === "");
    announce({ cls: "is-bad", state: "Off", detail: "x" });
    guard("a state change was not announced", node.textContent === "Off. x");
  }

  // Selected text inside the card holds a background render back too.
  c = card([fel("input", { name: "x" })]);
  const selected = { isCollapsed: false, anchorNode: c.kids[0] };
  doc.getSelection = () => selected;
  renders = 0;
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => {});
  guard("rendered over a text selection in the card", renders === 0);
  selected.isCollapsed = true;
  vm.runInContext("renderInBackground", ctx)(c, () => { renders++; }, () => {});
  guard("collapsed selection still held the render back", renders === 1);
  doc.getSelection = () => null;

  // T-279 / UX-3: pager - 20 rows per page, newest first, page clamped to the data.
  const logRows = () => created.filter((r) => r.tag === "li" && String(r.props.className).split(" ").includes("log-item"));
  const pagerText = () => assigned.filter(([w]) => w === "<span>.textContent").map(([, v]) => v);
  const run = (code) => vm.runInContext(code, ctx);
  created.length = 0; assigned.length = 0;
  run(`logPage = 0; renderLog(${JSON.stringify(bigLogData)})`);
  guard(`page 1 shows ${logRows().length} rows, want 20`, logRows().length === 20);
  guard("page 1 is not newest-first", logRows()[0] && created.some((r) => r.props.textContent === "d49.com"));
  guard("pager status missing on page 1", pagerText().some((v) => v.includes("1") && v.includes("3")));
  created.length = 0; assigned.length = 0;
  run(`logPage = 2; renderLogPage(document.createElement("div"))`);
  guard(`last page shows ${logRows().length} rows, want 10`, logRows().length === 10);
  created.length = 0;
  run(`logPage = 2; renderLog(${JSON.stringify(logData)})`);
  guard("page not clamped when the data shrank", run("logPage") === 0 && logRows().length === 1);
  run("logPage = 0");

  // T-297: an A/AAAA pair with the same outcome, seconds apart, is one row; a
  // different outcome, a later repeat or a third type stays its own row.
  {
    const e = (seq, qtype, extra) => Object.assign({}, logData.entries[0], { seq, domain: "p.example", qtype, decision: "ALLOWED", decision_source: "QUORUM", timestamp_ms: 1000 + seq }, extra);
    const shape = (entries) => run(`logRows(${JSON.stringify(entries)}).map((r) => r.map((x) => x.qtype + x.seq).join("+")).join(",")`);
    guard("A/AAAA pair not merged", shape([e(2, "AAAA"), e(1, "A")]) === "A1+AAAA2");
    guard("pair across an interleaved row not merged", shape([e(3, "AAAA"), Object.assign(e(2, "A"), { domain: "x.example" }), e(1, "A")]) === "A1+AAAA3,A2");
    guard("different outcomes merged", shape([e(2, "AAAA"), e(1, "A", { decision: "BLOCKED" })]) === "AAAA2,A1");
    guard("rows minutes apart merged", shape([e(2, "AAAA", { timestamp_ms: 900000 }), e(1, "A")]) === "AAAA2,A1");
    guard("two A rows merged", shape([e(2, "A"), e(1, "A")]) === "A2,A1");
    guard("HTTPS row merged", shape([e(2, "HTTPS_SVCB"), e(1, "A")]) === "HTTPS_SVCB2,A1");
    guard("a row used twice", shape([e(3, "AAAA"), e(2, "A"), e(1, "AAAA")]) === "A2+AAAA3,AAAA1");
    created.length = 0; assigned.length = 0;
    run(`logPage = 0; renderLog(${JSON.stringify({ entries: [e(1, "A"), e(2, "AAAA")], truncated: false })})`);
    guard(`a pair renders ${logRows().length} rows`, logRows().length === 1 && assigned.some(([, v]) => v === "A + AAAA"));
    created.length = 0; assigned.length = 0;
  }

  // UX-3: one row action, the one that undoes the decision; a blocked
  // quorum row names its blockers inline.
  {
    const rowButtons = () => assigned.filter(([w]) => w === "<button>.textContent").map(([, v]) => v);
    const one = (e) => JSON.stringify({ entries: [Object.assign({}, logData.entries[0], e)], truncated: false });
    created.length = 0; assigned.length = 0;
    run(`renderLog(${one({ decision: "BLOCKED" })})`);
    guard("blocked row lacks the allow action", rowButtons().includes(run(`t("log.addToAllowlistButton")`)) && !rowButtons().includes(run(`t("log.addToBlocklistButton")`)));
    assigned.length = 0;
    run(`renderLog(${one({ decision: "ALLOWED", decision_source: "QUORUM" })})`);
    guard("allowed row lacks the block action", rowButtons().includes(run(`t("log.addToBlocklistButton")`)) && !rowButtons().includes(run(`t("log.addToAllowlistButton")`)));
    assigned.length = 0;
    run(`renderLog(${one({ decision: "FAILED" })})`);
    guard("failed row offers an override", !rowButtons().includes(run(`t("log.addToBlocklistButton")`)) && !rowButtons().includes(run(`t("log.addToAllowlistButton")`)));
    const quorumBlock = { decision: "BLOCKED", decision_source: "QUORUM", voters: [{ provider_name: "quad9", status: { status: "BLOCK" } }, { provider_name: "z", status: { status: "ALLOW", ip_count: 1 } }] };
    guard("blocked quorum row does not name its blocker", run(`logSourceText(${JSON.stringify(Object.assign({}, logData.entries[0], quorumBlock))})`) === run(`t("log.blockedByTemplate", { providers: "quad9" })`));
    // T-230: the background-task schedules in words.
    guard("job schedule wording", run(`jobEvery(86400)`) === "every day" && run(`jobEvery(172800)`) === "every 2 days" && run(`jobEvery(604800)`) === "every 7 days" && run(`jobEvery(60)`) === "every minute" && run(`jobEvery(3)`) === "every 3 seconds" && run(`jobEvery(90)`) === "every 90 seconds" && run(`jobEvery(7200)`) === "every 2 hours");
    guard("adaptive job schedule", run(`jobScheduleText({ kind: "ADAPTIVE", idle_secs: 60, recheck_secs: 3 })`) === "every minute; while something fails — every 3 seconds");
    guard("unknown job schedule not left raw", run(`jobScheduleText({ kind: "CRON" })`) === null);
    guard("allowed quorum row still labelled", run(`logSourceText(${JSON.stringify(Object.assign({}, logData.entries[0], { decision: "ALLOWED", decision_source: "QUORUM" }))})`) === "");
    guard("protected hero with blocks has no log link", run(`heroPresentation("PROTECTED", { blocked: 3, total: 9 }).action`) === "show-blocked" && run(`heroPresentation("PROTECTED", { blocked: 0, total: 9 }).action`) === undefined);
    guard("non-quorum row got a blocker list", run(`logSourceText(${JSON.stringify(logData.entries[0])})`) === run(`t("log.source.cctldBlock")`));
    created.length = 0; assigned.length = 0;
  }

  // ARCH-12: an expanded voter-detail row marks the log card busy, so the
  // pushed log refresh waits instead of collapsing it.
  created.length = 0;
  run(`renderLog(${JSON.stringify(logData)})`);
  const detail = created.find((r) => r.parent && r.parent.tag === "li" && "pending" in r.dataset);
  guard("log voter detail is not marked [data-pending]", detail && detail.props.hidden === true);

  // T-250: a failed POST is reported inside its own card, which keeps its
  // controls and goes back to the server's last state. renderError()/the
  // SERVICE_UNREACHABLE hero stay reserved for the status fetch itself.
  doc.getElementById = (id) => elStub({ tag: `div#${id}`, props: {}, attrs: {}, parent: null });
  const realFetch = ctx.fetch;
  const routeFetch = (routes) => async (url, opts) => {
    if (url in routes) return routes[url](opts);
    return realFetch(url, opts);
  };
  const okJson = (body) => () => ({ ok: true, status: 200, json: async () => body });
  const failWith = (status) => () => ({ ok: false, status, json: async () => ({}) });
  const offline = () => { throw new TypeError("Failed to fetch"); };
  const spyOn = (name) => { const real = ctx[name]; const hits = []; ctx[name] = (...a) => { hits.push(a); }; return { hits, restore: () => { ctx[name] = real; } }; };
  const shown = (needle) => assigned.some(([, v]) => v.includes(needle));
  const serverStatus = { timeout_mode: "fail_open", serve_baseline_when_filters_unreachable: false, persisted: true, stats: { total: 0, in_flight: 0, blocked: 0 }, encrypted_persistence: {}, rating_filter: {} };
  run(`DICT = __dict; CURRENT_LOCALE = "en"`, Object.assign(ctx, { __dict: dicts.en }));
  run(`render(${JSON.stringify(serverStatus)})`);

  // Error path: /admin/config unreachable.
  // Other code still unsettled from earlier steps may call renderError for its own
  // stubbed fetch (HTTP 599); only this POST's own error counts.
  const errSpy = spyOn("renderError");
  const postErrorRendered = (msg) => errSpy.hits.some(([e]) => e && e.message === msg);
  ctx.fetch = routeFetch({ "/admin/config": offline });
  assigned.length = 0; created.length = 0;
  await run("onConfigChanged()");
  guard("failed config POST went to renderError (hero SERVICE_UNREACHABLE)", !postErrorRendered("Failed to fetch"));
  guard("failed config POST: no localized message in the card", shown(run(`t("timeoutConfig.applyFailedTemplate", { message: t("error.serviceUnreachable") })`)));
  guard("failed config POST: radio not put back to the server's mode", assigned.some(([w, v]) => w.endsWith(".innerHTML") && /value="fail_open" checked/.test(v)));
  // Error path: a 400 answer is not "service unreachable" either.
  ctx.fetch = routeFetch({ "/admin/config": failWith(400) });
  assigned.length = 0;
  await run("onConfigChanged()");
  guard("config POST 400 went to renderError", !postErrorRendered("HTTP 400") && shown("HTTP 400"));
  // Boundary: the next background status render keeps the message.
  assigned.length = 0;
  run(`render(${JSON.stringify(serverStatus)})`);
  guard("background status render dropped the config error", shown("HTTP 400"));
  // Happy: the next successful apply clears it.
  ctx.fetch = routeFetch({ "/admin/config": okJson(serverStatus) });
  assigned.length = 0;
  await run("onConfigChanged()");
  guard("successful config POST kept the old error", !shown("HTTP 400"));
  errSpy.restore();

  // Error path: a category flip and the follow-up GET both fail.
  run(`renderProviders(${JSON.stringify(providersData)})`);
  const panelSpy = spyOn("renderProvidersError");
  ctx.fetch = routeFetch({ "/admin/providers/set-category-enabled": offline, "/admin/providers": offline });
  assigned.length = 0; created.length = 0;
  await run(`flipCategory("SECURITY", true)`);
  guard("failed category flip replaced the cards with an error panel", panelSpy.hits.length === 0);
  guard("failed category flip: toggles gone", created.some((r) => r.props.name === "category-ADS_TRACKERS"));
  guard("failed category flip: no localized message", shown(run(`t("filterControls.categoryFlipFailedTemplate", { message: t("error.serviceUnreachable") })`)));
  guard("failed category flip: raw browser network text shown", !shown("Failed to fetch"));
  // Error path: provider toggle / preset add answered 500 (UX-4: a sentence,
  // not "HTTP 500"; T-298: "answered with an error", not "didn't respond").
  const svc = run(`t("error.serviceFailed")`);
  ctx.svc = svc;
  ctx.fetch = routeFetch({ "/admin/providers/set-enabled": failWith(500), "/admin/providers/add": failWith(500) });
  assigned.length = 0; created.length = 0;
  await run(`providerAction(() => setProviderEnabled("x", false), "providers.changeFailedTemplate")`);
  guard("failed provider toggle replaced the card with an error panel", panelSpy.hits.length === 0);
  guard("failed provider toggle: switch not put back", created.some((r) => r.props.name === "provider-x" && r.props.checked === true));
  guard("failed provider toggle: no localized message", shown(run(`t("providers.changeFailedTemplate", { message: svc })`)));
  await run(`providerAction(() => addProvider({ id: "y" }), "providers.addFailedTemplate")`);
  guard("failed preset add: no localized message", shown(run(`t("providers.addFailedTemplate", { message: svc })`)));
  // T-298: a failed hero action is announced, not only written into its button.
  ctx.fetch = routeFetch({ "/admin/install-cert": failWith(500) });
  assigned.length = 0;
  await run(`installCertFromHero(document.createElement("button"))`);
  {
    const failed = run(`t("hero.installFailedLabel")`);
    guard("failed cert install not announced", assigned.filter(([, v]) => v === failed).length >= 2);
  }
  // Boundary: a 5xx bumps the topic, so a background re-render follows - the messages survive it.
  assigned.length = 0;
  run(`renderProviders(${JSON.stringify(providersData)})`);
  guard("background providers render dropped the action errors", shown(run(`t("providers.addFailedTemplate", { message: svc })`)) && shown(run(`t("filterControls.categoryFlipFailedTemplate", { message: t("error.serviceUnreachable") })`)));
  // Misuse: a locale switch re-translates a message already on screen.
  run(`DICT = __dict; CURRENT_LOCALE = "uk"`, Object.assign(ctx, { __dict: dicts.uk }));
  assigned.length = 0;
  run(`renderProviders(${JSON.stringify(providersData)})`);
  guard("action error not re-translated on a locale switch", shown(run(`t("providers.addFailedTemplate", { message: svc })`)));
  run(`DICT = __dict; CURRENT_LOCALE = "en"`, Object.assign(ctx, { __dict: dicts.en }));
  // Happy: the next successful action clears both cards' messages.
  ctx.fetch = routeFetch({ "/admin/providers/set-enabled": okJson(providersData), "/admin/providers/set-category-enabled": okJson(providersData) });
  await run(`providerAction(() => setProviderEnabled("x", true), "providers.changeFailedTemplate")`);
  await run(`flipCategory("SECURITY", true)`);
  assigned.length = 0;
  run(`renderProviders(${JSON.stringify(providersData)})`);
  guard("successful actions kept the old errors", !shown(svc));
  // T-318: a refused interval change is reported in the jobs card, which
  // re-renders from the server so the select shows the live value again.
  ctx.fetch = routeFetch({ "/admin/jobs": (opts) => (opts && opts.method === "POST"
    ? { ok: false, status: 400, headers: { get: () => "application/json" }, json: async () => ({ reason: "JOB_INTERVAL_OUT_OF_RANGE" }) }
    : { ok: true, status: 200, json: async () => ({"jobs": [{"id": "CACHE_PERSISTER", "schedule": {"kind": "EVERY", "secs": 60}, "only_when": null, "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}]}) }) });
  assigned.length = 0; created.length = 0;
  await run(`saveJobInterval("CACHE_PERSISTER", 300)`);
  guard("refused job interval: no reason in the card", shown(run(`t("error.reason.JOB_INTERVAL_OUT_OF_RANGE")`)));
  guard("refused job interval: select not back on the server value", created.some((r) => r.tag === "option" && r.props.value === "60" && r.props.selected === true));
  guard("refused job interval: card left disabled", !created.some((r) => r.tag === "select" && r.props.disabled === true));
  // A change that applied but did not reach the disk says so.
  ctx.fetch = routeFetch({ "/admin/jobs": okJson({"jobs": [{"id": "CACHE_PERSISTER", "schedule": {"kind": "EVERY", "secs": 300}, "only_when": null, "editable": {"min_secs": 15, "max_secs": 900, "default_secs": 60, "choices": [15, 30, 60, 300, 900]}}], "persisted": false}) });
  assigned.length = 0; created.length = 0;
  await run(`saveJobInterval("CACHE_PERSISTER", 300)`);
  guard("unsaved job interval not flagged", shown(run(`t("warning.notPersisted")`)) && !shown(run(`t("error.reason.JOB_INTERVAL_OUT_OF_RANGE")`)));
  guard("applied job interval not shown", created.some((r) => r.tag === "option" && r.props.value === "300" && r.props.selected === true));
  run(`jobsOutcome = null`);
  // Happy: a custom provider added through the form is a successful action too.
  ctx.fetch = routeFetch({ "/admin/providers/set-enabled": failWith(500), "/admin/providers/add": okJson(providersData) });
  await run(`providerAction(() => setProviderEnabled("x", false), "providers.changeFailedTemplate")`);
  run("customFormNode = null; customFormRefs = null");
  created.length = 0;
  run("customProviderForm()");
  const formField = (id) => created.find((r) => r.props.id === id).proxy;
  formField("custom-provider-id").value = "my-dns";
  formField("custom-provider-url").value = "https://dns.example/dns-query";
  formField("custom-provider-name").value = "My DNS";
  const formAdd = created.find((r) => r.tag === "button" && r.listeners.click);
  await formAdd.listeners.click[0]();
  assigned.length = 0;
  run(`renderProviders(${JSON.stringify(providersData)})`);
  guard("custom provider added, old action error kept", !shown(svc));
  run("customFormNode = null; customFormRefs = null");
  // No data at all yet (first load failed): the panel is still the honest answer.
  run("lastProvidersData = null");
  ctx.fetch = routeFetch({ "/admin/providers/set-enabled": offline });
  await run(`providerAction(() => setProviderEnabled("x", true), "providers.changeFailedTemplate")`);
  guard("no cached providers: error panel not shown", panelSpy.hits.length === 1);
  panelSpy.restore();
  // T-291: "Older" on the last fetched page asks for entries before the
  // oldest seq shown and appends them as the next page.
  const olderUrls = [];
  const olderChunk = { entries: [Object.assign({}, logData.entries[0], { seq: 3, domain: "older.com" })], truncated: false };
  ctx.fetch = async (url, opts) => {
    if (typeof url === "string" && url.startsWith("/admin/log?")) { olderUrls.push(url); return okJson(olderChunk)(); }
    return realFetch(url, opts);
  };
  const seqLog = { entries: Array.from({ length: 50 }, (_, i) => Object.assign({}, logData.entries[0], { seq: 10 + i, domain: `s${i}.com` })), truncated: true };
  run(`logPage = 0; renderLog(${JSON.stringify(seqLog)})`);
  await run(`loadOlderLog(document.createElement("div"))`);
  guard(`older fetch did not ask before the oldest seq: ${olderUrls[0]}`, olderUrls.length === 1 && /[?&]before_seq=10(&|$)/.test(olderUrls[0]) && /[?&]limit=1000(&|$)/.test(olderUrls[0]));
  guard("older entries not appended", run("logEntriesNewestFirst.length") === 51 && run("logEntriesNewestFirst[50].domain") === "older.com");
  guard("older page not shown", run("logPage") === 1);
  guard("a short last chunk still offers more", run("logHasOlder") === false);
  run("logPage = 0; logHasOlder = false");

  // T-291 review: shortening a stored window asks first (it deletes days
  // from disk); at 24h with the disk on there is a direct way to erase.
  run(`logRetentionPrompt = null; logRetentionError = null; lastLogPolicy = { retention: "30d", persist: true, disk: "ACTIVE" }; chooseLogRetention("3d")`);
  guard("30d -> 3d on disk applied without a confirm", run("logRetentionPrompt") === "shrink");
  run(`logRetentionPrompt = null; lastLogPolicy = { retention: "3d", persist: true, disk: "ACTIVE" }`);
  const posts = [];
  ctx.fetch = async (url, opts) => { posts.push([url, opts && opts.body]); return okJson({ persisted: true, query_log_disk: "ACTIVE" })(); };
  run(`chooseLogRetention("30d")`);
  guard("3d -> 30d on disk asked for a confirm", run("logRetentionPrompt") === null && posts.length === 1);
  created.length = 0;
  run(`logRetentionPrompt = null; lastLogPolicy = { retention: "24h", persist: true, disk: "ACTIVE" }; renderLogRetention()`);
  const eraseLabel = run(`t("log.retention.eraseButton")`);
  guard("24h on disk offers no erase button", created.some((r) => r.tag === "button" && r.props.textContent === eraseLabel));
  run("logRetentionPrompt = null; lastLogPolicy = null");
  ctx.fetch = realFetch;
  run("providersActionError = null; filterControlsActionError = null; configApplyError = null");

  // T-280: a 400 that names its reason shows the localized reason; anything
  // else (older service, odd body, unknown reason) keeps the bare "HTTP 400".
  const reply400 = (body, type = "application/json") => ({
    ok: false, status: 400,
    headers: { get: (h) => (h.toLowerCase() === "content-type" ? type : null) },
    json: async () => { if (body instanceof Error) throw body; return body; },
  });
  ctx.__r = null;
  const errorText = async (response) => { ctx.__r = response; return (await run("responseError(__r)")).message; };
  guard("reason not localized", (await errorText(reply400({ reason: "INVALID_COUNTRY_CODE" }))) === dicts.en["error.reason.INVALID_COUNTRY_CODE"]);
  const tooLarge = await errorText(reply400({ reason: "VALUE_TOO_LARGE", field: "stale_grace_secs", max: 604800 }));
  guard(`VALUE_TOO_LARGE lost its field label or cap: ${tooLarge}`, tooLarge.includes(dicts.en["cacheConfig.field.staleGrace"]) && tooLarge.includes("604800") && !tooLarge.includes("{"));
  guard("VALUE_TOO_LARGE without field/max not the bare status", (await errorText(reply400({ reason: "VALUE_TOO_LARGE" }))) === "HTTP 400");
  guard("unknown reason not the bare status", (await errorText(reply400({ reason: "NO_SUCH_REASON" }))) === "HTTP 400");
  guard("prototype key taken as a reason", (await errorText(reply400({ reason: "__proto__" }))) === "HTTP 400");
  guard("missing reason not the bare status", (await errorText(reply400({}))) === "HTTP 400");
  guard("non-JSON body parsed", (await errorText(reply400({ reason: "INVALID_VALUE" }, "text/plain"))) === "HTTP 400");
  guard("unparsable body threw out of responseError", (await errorText(reply400(new SyntaxError("bad json")))) === "HTTP 400");
  guard("old service shape (no headers) not the bare status", (await errorText({ ok: false, status: 400, json: async () => ({}) })) === "HTTP 400");
  run("DICT = {}");
  guard("unloaded dictionary not the bare status", (await errorText(reply400({ reason: "INVALID_VALUE" }))) === "HTTP 400");
  run(`DICT = __dict; CURRENT_LOCALE = "uk"`, Object.assign(ctx, { __dict: dicts.uk }));
  guard("reason not localized in uk", (await errorText(reply400({ reason: "INVALID_VALUE" }))) === dicts.uk["error.reason.INVALID_VALUE"]);
  run(`DICT = __dict; CURRENT_LOCALE = "en"`, Object.assign(ctx, { __dict: dicts.en }));
  // Happy, end to end: a refused config POST shows the reason inside its card.
  ctx.fetch = routeFetch({ "/admin/config": () => reply400({ reason: "INVALID_VALUE" }) });
  assigned.length = 0;
  await run("onConfigChanged()");
  guard("config POST 400 reason not shown in the card", shown(run(`t("timeoutConfig.applyFailedTemplate", { message: t("error.reason.INVALID_VALUE") })`)));
  // Pinned limitation (KNOWN-LIMITATIONS.md): the reason is fixed in the
  // locale it failed in; a switch re-translates only the card's template.
  run(`DICT = __dict; CURRENT_LOCALE = "uk"`, Object.assign(ctx, { __dict: dicts.uk }));
  assigned.length = 0;
  run(`render(${JSON.stringify(serverStatus)})`);
  guard("reason after a locale switch changed - update KNOWN-LIMITATIONS.md", shown(run(`t("timeoutConfig.applyFailedTemplate", { message: ${JSON.stringify(dicts.en["error.reason.INVALID_VALUE"])} })`)));
  run(`DICT = __dict; CURRENT_LOCALE = "en"`, Object.assign(ctx, { __dict: dicts.en }));
  ctx.fetch = realFetch;
  run("configApplyError = null");

  // T-277: the push-stream client.
  const timers = [];
  let timerId = 1;
  ctx.setTimeout = (fn, ms) => { const id = timerId++; timers.push({ id, fn, ms }); return id; };
  ctx.clearTimeout = (id) => { const i = timers.findIndex((tm) => tm.id === id); if (i >= 0) timers.splice(i, 1); };
  const intervals = new Map();
  ctx.setInterval = (fn, ms) => { const id = timerId++; intervals.set(id, { fn, ms }); return id; };
  ctx.clearInterval = (id) => intervals.delete(id);
  const fire = (ms) => { const due = timers.filter((tm) => tm.ms === ms); due.forEach((tm) => { ctx.clearTimeout(tm.id); tm.fn(); }); return due.length; };
  const sources = [];
  class FakeEventSource {
    constructor(url) { this.url = url; this.readyState = 0; this.listeners = {}; sources.push(this); }
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
    emit(type, data) { (this.listeners[type] || []).forEach((fn) => fn({ data })); }
    close() { this.readyState = 2; }
  }
  FakeEventSource.CONNECTING = 0; FakeEventSource.OPEN = 1; FakeEventSource.CLOSED = 2;
  ctx.EventSource = FakeEventSource;
  const spied = ["render", "renderProtectionHero", "refresh", "refreshOverrides", "refreshProviders", "refreshCacheConfig", "refreshGeoip", "refreshMaxmind", "refreshCctldBlock", "refreshRatingFilter", "refreshBlocklistBundles", "refreshLog"];
  const spy = {};
  for (const name of spied) { spy[name] = []; ctx[name] = (...args) => { spy[name].push(args); }; }
  const BG = run("BACKGROUND");
  const unreachableCls = run(`heroPresentation("SERVICE_UNREACHABLE").cls`);
  const heroDown = () => spy.renderProtectionHero.filter(([p]) => p && p.cls === unreachableCls).length;
  const topicCards = { overrides: "refreshOverrides", providers: "refreshProviders", "cache-config": "refreshCacheConfig", geoip: "refreshGeoip", maxmind: "refreshMaxmind", cctld: "refreshCctldBlock", "rating-filter": "refreshRatingFilter", "blocklist-bundles": "refreshBlocklistBundles" };

  run("startLiveUpdates()");
  let es = sources[0];
  guard("stream not opened at /admin/events", es && es.url === "/admin/events");
  es.readyState = 1; es.emit("open");
  guard("first open re-fetched every card (bootstrap already did)", spy.refreshOverrides.length === 0);
  guard("polling running while the stream is open", intervals.size === 0);
  es.emit("status", JSON.stringify({ marker: 7 }));
  guard("status event not rendered", spy.render.length === 1 && spy.render[0][0].marker === 7);
  for (const [topic, fn] of Object.entries(topicCards)) {
    es.emit(topic, "1");
    guard(`event ${topic} did not re-fetch its card in BACKGROUND mode`, spy[fn].length === 1 && spy[fn][0][0] === BG);
  }
  es.emit("log", "1"); es.emit("log", "2"); es.emit("log", "3");
  guard("log refreshed before the throttle window", spy.refreshLog.length === 0);
  fire(1000);
  guard("three log events must give one log re-fetch", spy.refreshLog.length === 1 && spy.refreshLog[0][0] === BG);
  run("logPage = 1");
  es.emit("log", "4");
  guard("a log event re-fetched while reading an older page", fire(1000) === 0 && spy.refreshLog.length === 1);
  run("logPage = 0");
  // A list whose top the page has scrolled past is held the same way (new
  // rows would shift what is being read).
  const scrolledList = { contains: () => false, getBoundingClientRect: () => ({ top: -300 }) };
  vm.runInContext("currentLogList = __list", Object.assign(ctx, { __list: scrolledList }));
  es.emit("log", "5");
  guard("a log event re-fetched while the list was scrolled down", fire(1000) === 0 && spy.refreshLog.length === 1);
  guard("scrolled list not reported as paused", run("logLiveText()") === run(`t("log.livePaused")`));
  run("currentLogList = null; logUpdateMissed = false");

  // Silence: hero says unreachable at once, the poll takes over, a reconnect is scheduled.
  es.emit("ping", "");
  guard("silence fired too early", fire(25000) === 1);
  guard("silent stream not closed", es.readyState === 2);
  guard("silence did not show SERVICE_UNREACHABLE", heroDown() === 1);
  guard("silence did not start the poll", intervals.size === 1 && spy.refresh.length === 1);
  guard("no reconnect after silence", fire(5000) === 1 && sources.length === 2);

  // Reconnect: poll stops, every card catches up on what it missed.
  es = sources[1];
  es.readyState = 1; es.emit("open");
  guard("poll kept running after reconnect", intervals.size === 0);
  guard("reconnect did not re-fetch every card", Object.values(topicCards).every((fn) => spy[fn].length === 2));

  // A non-200 answer (503) closes the stream without calling the service down.
  es.readyState = 2; es.emit("error");
  guard("503 shown as SERVICE_UNREACHABLE", heroDown() === 1);
  guard("503 did not fall back to polling", intervals.size === 1);
  guard("503: no reconnect scheduled", fire(5000) === 1 && sources.length === 3);

  // A dropped connection (browser retrying) is the service being gone.
  es = sources[2];
  es.readyState = 0; es.emit("error");
  guard("dropped connection not shown as SERVICE_UNREACHABLE", heroDown() === 2);
  guard("events from a stream already given up on still act", (() => { const before = spy.render.length; es.emit("status", "{}"); return spy.render.length === before; })());
  guard("backoff did not grow", fire(10000) === 1);
  run("pushLost(false); stopPolling()");
  timers.length = 0;

  // T-305 batch 5b: a 401 naming a sign-in reason waits for the sign-in and
  // sends the request again with the session; any other 401 is the caller's.
  {
    const sent = [];
    const answers = [
      { ok: false, status: 401, headers: { get: () => "application/json" }, clone() { return { json: async () => ({ reason: "LOGIN_REQUIRED", hostname: "srv" }) }; } },
      { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({}) },
    ];
    ctx.fetch = async (url, init) => { sent.push([url, init.headers.get("Authorization")]); return answers.shift(); };
    let dialogs = 0;
    ctx.showSignInDialog = (body, done) => { dialogs++; vm.runInContext(`saveSession({ token: "tok", idle_timeout_secs: 900, max_lifetime_secs: 28800 })`, ctx); done(); };
    const response = await vm.runInContext(`adminFetch("/admin/status")`, ctx);
    guard("sign-in: request not sent again", sent.length === 2 && response.status === 200);
    guard("sign-in: one dialog", dialogs === 1);
    guard("sign-in: retry without the session", sent[0][1] === null && sent[1][1] === "Bearer tok");
    guard("sign-in: the header names the server before any status", vm.runInContext("refusalEdition", ctx) === "SERVER");
    ctx.fetch = async () => ({ ok: false, status: 401, headers: { get: () => "text/plain" } });
    const plain = await vm.runInContext(`adminFetch("/admin/status")`, ctx);
    guard("plain 401 opened a sign-in", plain.status === 401 && dialogs === 1);
    run("forgetSession()");
  }

  // T-307: the desktop's OPEN_FROM_TRAY refusal opens the "from the tray"
  // panel, and a desktop session is not a server edition.
  {
    ctx.fetch = async () => ({ ok: false, status: 401, headers: { get: () => "application/json" }, clone() { return { json: async () => ({ reason: "OPEN_FROM_TRAY" }) }; } });
    let shown = null;
    // The stub above finished its dialog synchronously, which leaves the
    // shared promise settled; a real dialog never does.
    run("signInPending = null");
    ctx.showSignInDialog = (body) => { shown = body.reason; };
    vm.runInContext(`adminFetch("/admin/status")`, ctx);
    await new Promise((resolve) => setImmediate(resolve));
    guard("desktop refusal: no tray panel", shown === "OPEN_FROM_TRAY");
    guard("desktop refusal: header not Desktop", vm.runInContext("refusalEdition", ctx) === "DESKTOP");
    run(`saveSession({ token: "d", max_lifetime_secs: 43200 }); lastStatus = { edition: "DESKTOP" }; applyEdition()`);
    guard("desktop session read as the server edition", vm.runInContext("serverEdition()", ctx) === false);
    guard("desktop session takes the server wording", vm.runInContext(`tEdition("selftest.intro")`, ctx) === vm.runInContext(`t("selftest.intro")`, ctx));
    guard("desktop session offers sign-out", vm.runInContext("signOutButton.hidden", ctx) === true);
    run("lastStatus = null; refusalEdition = null; forgetSession()");
  }

  // The server's event stream read through fetch: frames split across chunks.
  {
    const chunks = ["event: status\ndata: {\"a\"", ":1}\n\nevent: ping\ndata: \n\nevent: overrides\ndata: 3\n\n"];
    ctx.TextDecoderStream = class {};
    ctx.AbortController = class { constructor() { this.signal = {}; } abort() {} };
    ctx.fetch = async () => ({ ok: true, body: { pipeThrough: () => ({ getReader: () => ({ read: async () => (chunks.length ? { value: chunks.shift(), done: false } : { done: true }) }) }) } });
    const seen = [];
    await new Promise((resolve) => {
      const es = vm.runInContext(`new FetchEventSource("/admin/events")`, ctx);
      ["open", "status", "ping", "overrides"].forEach((type) => es.addEventListener(type, (e) => seen.push(`${type}:${e.data === undefined ? "" : e.data}`)));
      es.addEventListener("error", () => { seen.push(`error:${es.readyState}`); resolve(); });
    });
    guard("fetch stream frames", seen.join("|") === 'open:|status:{"a":1}|ping:|overrides:3|error:2');
  }

  // No EventSource at all: the old poll.
  delete ctx.EventSource;
  run("eventSource = null; pollTimer = null; startLiveUpdates()");
  guard("no EventSource: poll not started", intervals.size >= 1);
  console.log(`locales=${Object.keys(dicts).length} calls=${calls.length} xss=${xssCalls.length} failures=${failures}`);
  process.exit(failures ? 1 : 0);
})();
