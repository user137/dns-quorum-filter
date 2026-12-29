// T-149: ported from the deleted dnsqb-ui/ui/main.js (Tauri) - no local
// optimistic state, every action re-fetches/returns the live status from
// dnsqb-service, and every render below comes straight from that response.
// If the service isn't reachable, the error panel renders instead of the
// controls - never a fake 0/0 stat (Три Б). `window.__TAURI__.core.invoke`
// calls became same-origin `fetch()` calls - no CORS needed, the existing
// `content_type_is_json` CSRF gate on `/admin/config` still applies.

const appTitle = document.getElementById("app-title");
const appBody = document.getElementById("app-body");
// UX-3: the "blocked" figure opens the log filtered to blocked rows.
appBody.addEventListener("click", (event) => {
  const link = event.target && event.target.closest ? event.target.closest("[data-log-filter]") : null;
  if (link) {
    showBlockedInLog(true);
    document.getElementById("log-body").scrollIntoView({ block: "start" });
  }
});
const providersBody = document.getElementById("providers-body");
const overridesBody = document.getElementById("overrides-body");
const cacheConfigBody = document.getElementById("cache-config-body");
const jobsBody = document.getElementById("jobs-body");
const geoipBody = document.getElementById("geoip-body");
const geoipMaxmindBody = document.getElementById("geoip-maxmind-body");
const logBody = document.getElementById("log-body");
// T-176:
const protectionHero = document.getElementById("protection-hero");
const heroLastQuery = document.getElementById("hero-last-query");
const startupTaskRow = document.getElementById("startup-task-row");
const filterControlsBody = document.getElementById("filter-controls-body");
const timeoutConfigBody = document.getElementById("timeout-config-body");
// T-127/T-128: the rating-filter «bubble» card + its always-visible badge.
const ratingFilterBody = document.getElementById("rating-filter-body");
const ratingFilterBadge = document.getElementById("rating-filter-badge");
// T-218 Фаза 7, Батч 7.4 частина 3: the public blocklist-bundles card.
const blocklistBundlesBody = document.getElementById("blocklist-bundles-body");
// Фаза 5, Батч 5.3: the ccTLD-block card (T-118).
const cctldBlockBody = document.getElementById("cctld-block-body");
// T-151 Батч 5.2: static, never rewritten by render()/renderProtectionHero() -
// see the comment on #locale-switcher in index.html.
const localeSelect = document.getElementById("locale-select");
const localeSwitcherLabel = document.getElementById("locale-switcher-label");

// T-151 Батч 5.2: i18n infra. Flat per-locale JSON (crates/dnsqb-service/ui/i18n/<code>.json),
// two value shapes - plain string, or a pluralized object (keys per Intl.PluralRules
// .resolvedOptions().pluralCategories, see ui/i18n/GLOSSARY.md's measured table) selected via
// Intl.PluralRules for a count-dependent string. Only FIELD_HELP + HERO_PRESENTATION + one plural
// key (zoneDomainCount) are migrated - pilot scope, DECISIONS.md; the rest of the page's text is
// Батч 5.4 (a different axis - more keys within these locales, not more locales for these keys).
// T-236: grown from ["uk", "en"] to the full 36-culture set windows-archiver-wrapper's own
// PasswordMessages.*.resx ships (+ en, the neutral default) - see DECISIONS.md and
// ui/i18n/GLOSSARY.md for the sr-Latn-not-bare-sr rationale.
const SUPPORTED_LOCALES = [
  "ar", "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "he", "hi", "hr", "hu", "id",
  "it", "ja", "ko", "lt", "lv", "nb", "nl", "pl", "pt", "ro", "sk", "sl", "sr-Latn", "sv", "sw",
  "th", "tr", "uk", "ur", "vi", "zh",
];
const LOCALE_STORAGE_KEY = "dqf-locale";
// T-236: the only three RTL scripts in SUPPORTED_LOCALES. document.dir is set from this in
// setLocale()/bootstrap - correct text direction/alignment, but NOT a mirrored flex/grid layout
// (KNOWN-LIMITATIONS.md: that's a separate, much larger CSS-logical-properties effort).
const RTL_LOCALES = ["ar", "he", "ur"];

function resolveLocale(code) {
  return SUPPORTED_LOCALES.includes(code) ? code : "en";
}

function detectLocale() {
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (stored) {
      return resolveLocale(stored);
    }
  } catch {
    // localStorage unavailable (private mode etc.) - fall through to navigator.language
  }
  return resolveLocale((navigator.language || "en").split("-")[0].toLowerCase());
}

let CURRENT_LOCALE = detectLocale();
// Now, not after the dictionary fetch, so <html lang> matches the page as soon
// as script runs. Did not stop Firefox's translation offer - see T-302.
applyDocumentLanguage();
let DICT = {};

// Kicked off at parse time so every top-level render kickoff below (refresh(),
// refreshRatingFilter(), refreshBlocklistBundles()) can await the same promise
// instead of racing it. On failure DICT stays {} - t()/tPlural() then degrade
// visibly (return the key / the raw number) instead of the page staying blank
// forever (Три Б: a live, ugly page beats a silently empty one).
const DICTIONARY_READY = loadDictionary(CURRENT_LOCALE).catch(() => {});

async function loadDictionary(locale) {
  const response = await fetch(`/admin/ui/i18n/${locale}.json`);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  DICT = await response.json();
}

// Missing key returns the key itself, never silently blank - a visible seam
// beats a silently absent label (Три Б).
function t(key, vars) {
  let value = DICT[key];
  if (value === undefined) {
    return key;
  }
  if (vars) {
    for (const [name, replacement] of Object.entries(vars)) {
      value = value.replaceAll(`{${name}}`, replacement);
    }
  }
  return value;
}

function tPlural(key, n) {
  const entry = DICT[key];
  if (entry === undefined) {
    return String(n);
  }
  const category = new Intl.PluralRules(CURRENT_LOCALE).select(n);
  const template = entry[category] ?? entry.other;
  return template.replace("{n}", n);
}

const CACHE_FIELD_LABEL_KEYS = {
  clamp_min_secs: "cacheConfig.field.clampMin",
  clamp_max_secs: "cacheConfig.field.clampMax",
  block_verdict_ttl_secs: "cacheConfig.field.blockVerdictTtl",
  stale_grace_secs: "cacheConfig.field.staleGrace",
  max_capacity: "cacheConfig.field.maxCapacity",
};

// UX-4: the text shown for a failed action. fetch() rejects with a TypeError
// carrying the browser's own (untranslated) wording when the service can't be
// reached at all; that becomes the same "service didn't respond" line. Only
// that one shape - any other TypeError is a page bug and keeps its message.
// ("Failed to fetch" Chromium, "NetworkError when attempting to fetch
// resource." Firefox, "Load failed" Safari.)
function errorMessage(err) {
  if (err && err.name === "TypeError" && /fetch|load failed/i.test(err.message)) {
    return tEdition("error.serviceUnreachable");
  }
  return (err && err.message) || String(err);
}

// T-280: a refused /admin/* request names a closed reason in its 400 body.
// No body (an older service), a non-JSON one, an unknown reason or an unloaded
// dictionary all keep the bare status this page showed before. Never throws.
async function responseError(response) {
  // UX-4: a 5xx says what to do, not "HTTP 500" - and that the service did
  // answer (T-298): "didn't respond" is for a request that never got there.
  const fallback = new Error(
    response.status >= 500 ? t("error.serviceFailed") : `HTTP ${response.status}`,
  );
  let body;
  try {
    const type = response.headers && response.headers.get("Content-Type");
    if (!type || !type.startsWith("application/json")) {
      return fallback;
    }
    body = await response.json();
  } catch (_err) {
    // A truncated or unparsable body is no reason - keep the bare status.
    return fallback;
  }
  const reason = body && typeof body.reason === "string" ? body.reason : "";
  const key = `error.reason.${reason}`;
  if (!reason || !Object.prototype.hasOwnProperty.call(DICT, key)) {
    return fallback;
  }
  if (reason !== "VALUE_TOO_LARGE") {
    return new Error(t(key));
  }
  if (typeof body.field !== "string" || typeof body.max !== "number") {
    return fallback;
  }
  const labelKey = CACHE_FIELD_LABEL_KEYS[body.field];
  const field = labelKey ? t(labelKey) : body.field;
  return new Error(t(key, { field, max: String(body.max) }));
}

// T-305 batch 5b: the server edition signs the browser in. Every /admin/*
// request goes through adminFetch(): with a session it sends the Bearer token;
// a 401 that names a sign-in reason opens one sign-in dialog over the page
// (nothing typed underneath is lost) and the request is sent again once
// signed in.
// T-307: the desktop has no password. The tray opens this page with a
// one-time code in the fragment (#login=), traded here for a session; a 401
// saying OPEN_FROM_TRAY means "open the settings from the tray icon".
const SESSION_STORAGE_KEY = "dnsqb.session";
const SESSION_WARN_MS = 2 * 60 * 1000;
const SIGN_IN_REASONS = [
  "LOGIN_REQUIRED", "NO_PASSWORD", "PASSWORD_FILE_INVALID", "WRONG_PASSWORD", "SETUP_LINK_INVALID",
];
// Read once, then dropped from the address bar and history: the token sets
// the password, so it must not stay where a screenshot or a bookmark keeps it.
let setupToken = null;
let loginCode = null;
if (window.location.hash.startsWith("#login=")) {
  loginCode = window.location.hash.slice("#login=".length) || null;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}
if (window.location.hash.startsWith("#setup=")) {
  setupToken = window.location.hash.slice("#setup=".length) || null;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}
// The link pasted into a tab that is already open changes only the fragment.
window.addEventListener("hashchange", () => {
  if (window.location.hash.startsWith("#setup=") || window.location.hash.startsWith("#login=")) {
    window.location.reload();
  }
});

function loadSession() {
  try {
    const session = JSON.parse(sessionStorage.getItem(SESSION_STORAGE_KEY) || "null");
    return session && typeof session.token === "string" ? session : null;
  } catch (_err) {
    // Storage off or a value this page did not write: no session.
    return null;
  }
}

function storeSession() {
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(currentSession));
  } catch (_err) {
    // Storage off: the session lives as long as this page.
  }
}

function saveSession(answer) {
  const now = Date.now();
  // A desktop session has no idle limit and no password to sign in again.
  const desktop = typeof answer.idle_timeout_secs !== "number";
  currentSession = {
    token: answer.token,
    desktop,
    idleMs: desktop ? null : answer.idle_timeout_secs * 1000,
    endsAt: now + answer.max_lifetime_secs * 1000,
    lastWrite: now,
  };
  storeSession();
  renderSessionControls();
  // The server ends a stream when the session that opened it ends: a password
  // change must not read as "service unreachable", and a sign-in after a lost
  // stream need not wait out the reconnect back-off.
  if (eventSource !== null || reconnectTimer !== null) {
    reopenEventStream();
  }
}

function forgetSession() {
  currentSession = null;
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch (_err) {
    // Nothing stored to remove.
  }
  renderSessionControls();
}

// A setup link sets a new password, which ends every session anyway: this
// tab's is dropped so the first request asks for the setup form. (Not
// `forgetSession()`: the header controls it renders do not exist yet.)
let currentSession = setupToken || loginCode ? null : loadSession();
if (setupToken || loginCode) {
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch (_err) {
    // Nothing stored to remove.
  }
}

// From the status, or before it from a sign-in refusal (T-323: so the sign-in
// screen does not show desktop cards) - a session alone no longer tells the
// editions apart (T-307).
function serverEdition() {
  return (lastStatus?.edition ?? refusalEdition) === "SERVER";
}

// T-316: the edition's name, after the app's in the header and the tab
// title. A product name like the app's, so not translated. Every
// EditionView has one (admin_ui's test); a page this service serves never
// meets another.
const EDITION_NAMES = { DESKTOP: "Desktop", SERVER: "Server" };
// Before the first status, a sign-in refusal names the edition: only the
// desktop says OPEN_FROM_TRAY.
let refusalEdition = null;

function renderEditionName() {
  const edition = lastStatus?.edition ?? refusalEdition;
  const name = edition === null ? "" : (EDITION_NAMES[edition] ?? "");
  document.getElementById("app-edition").textContent = name;
  document.title = name ? `DNS Quorum Filter ${name}` : "DNS Quorum Filter";
}

// The server-edition wording of a key when the dictionary has one.
function tEdition(key, vars) {
  const serverKey = `${key}.server`;
  return serverEdition() && Object.prototype.hasOwnProperty.call(DICT, serverKey)
    ? t(serverKey, vars)
    : t(key, vars);
}

async function signInRequiredBody(response) {
  try {
    const type = response.headers.get("Content-Type") || "";
    if (!type.startsWith("application/json")) {
      return null;
    }
    const body = await response.clone().json();
    return body && (SIGN_IN_REASONS.includes(body.reason) || body.reason === OPEN_FROM_TRAY)
      ? body
      : null;
  } catch (_err) {
    // Not the sign-in body: the caller sees the plain 401.
    return null;
  }
}

// `signInOnRefusal: false` returns a sign-in 401 instead of asking for a
// sign-in (signing out of a session that already ended).
async function adminFetch(url, init = {}, { signInOnRefusal = true } = {}) {
  if (desktopLogin) {
    await desktopLogin;
  }
  const method = (init.method || "GET").toUpperCase();
  // Loops only after a sign-in the user completed, or once a newer session
  // replaced the one a refused request carried.
  for (;;) {
    const headers = new Headers(init.headers || {});
    const sent = currentSession ? currentSession.token : null;
    if (sent) {
      headers.set("Authorization", `Bearer ${sent}`);
    }
    const response = await fetch(url, { ...init, headers });
    if (response.status !== 401) {
      // The service extends a session on every write it lets through.
      if (currentSession && method === "POST") {
        currentSession.lastWrite = Date.now();
        storeSession();
        renderSessionControls();
      }
      return response;
    }
    const body = await signInRequiredBody(response);
    if (!body) {
      return response;
    }
    // A request sent before a sign-in or a password change comes back refused
    // with the old token; the new session is still good.
    if (currentSession && currentSession.token !== sent) {
      continue;
    }
    forgetSession();
    if (!signInOnRefusal) {
      return response;
    }
    refusalEdition = body.reason === OPEN_FROM_TRAY ? "DESKTOP" : "SERVER";
    applyEdition();
    await signIn(body);
  }
}

const OPEN_FROM_TRAY = "OPEN_FROM_TRAY";
const DESKTOP_LOGIN_URL = "/admin/desktop/login";

// T-307: trades the tray's one-time code for a session before any other
// request. A used or expired code just leaves no session: the first request
// then shows the "open from the tray" panel.
async function exchangeLoginCode(code) {
  try {
    const response = await fetch(DESKTOP_LOGIN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    if (response.ok) {
      saveSession(await response.json());
    }
  } catch (_err) {
    // Service unreachable: the first request says so.
  }
}

const desktopLogin = loginCode ? exchangeLoginCode(loginCode) : null;
loginCode = null;

// One dialog for every request waiting on a sign-in.
let signInPending = null;

function signIn(body) {
  if (!signInPending) {
    signInPending = new Promise((resolve) => {
      showSignInDialog(body, () => {
        signInPending = null;
        resolve();
      });
    });
  }
  return signInPending;
}

function retryAfterSecs(response) {
  const secs = Number.parseInt(response.headers.get("Retry-After") || "", 10);
  return Number.isFinite(secs) && secs > 0 ? secs : 1;
}

function authField(labelKey, input) {
  const label = document.createElement("label");
  label.className = "sign-in-field";
  const text = document.createElement("span");
  text.textContent = t(labelKey);
  label.append(text, input);
  return label;
}

function authPasswordInput(autocomplete, name) {
  const input = document.createElement("input");
  input.type = "password";
  input.name = name;
  input.required = true;
  input.autocomplete = autocomplete;
  return input;
}

function passwordProblemText(problem) {
  const key = `signIn.problem.${problem}`;
  return Object.prototype.hasOwnProperty.call(DICT, key) ? t(key) : t("signIn.failed");
}

function showSignInDialog(body, done) {
  const dialog = document.createElement("dialog");
  dialog.className = "sign-in-dialog";
  dialog.setAttribute("aria-labelledby", "sign-in-heading");
  // Nothing on this page works without a session: Escape does not close it.
  dialog.addEventListener("cancel", (event) => event.preventDefault());
  const heading = document.createElement("h2");
  heading.id = "sign-in-heading";
  const message = document.createElement("p");
  message.className = "sign-in-message";
  message.setAttribute("role", "alert");
  dialog.append(heading, message);
  const finish = (answer) => {
    saveSession(answer);
    dialog.close();
    dialog.remove();
    done();
  };
  const host = typeof body.hostname === "string" && body.hostname ? body.hostname : "";
  const username = host ? `dnsqb@${host}` : "dnsqb";

  if (body.reason === OPEN_FROM_TRAY) {
    // Nothing here can sign in: only the tray holds what opens this page.
    // The dialog stays; requests waiting on it never resume.
    heading.textContent = t("desktopAccess.heading");
    message.textContent = t("desktopAccess.body");
  } else if (setupToken) {
    heading.textContent = t("signIn.setupHeading");
    message.textContent = t("signIn.setupIntro");
    const form = document.createElement("form");
    const user = document.createElement("input");
    user.type = "text";
    user.name = "username";
    user.autocomplete = "username";
    user.value = username;
    user.readOnly = true;
    const first = authPasswordInput("new-password", "new-password");
    // The user field is a read-only hint for password managers.
    first.autofocus = true;
    const second = authPasswordInput("new-password", "repeat-password");
    const submit = document.createElement("button");
    submit.type = "submit";
    submit.textContent = t("signIn.setupSubmit");
    form.append(
      authField("signIn.username", user), authField("signIn.newPassword", first),
      authField("signIn.repeatPassword", second), submit,
    );
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (first.value !== second.value) {
        message.textContent = t("signIn.mismatch");
        return;
      }
      submit.disabled = true;
      try {
        const response = await fetch(ADMIN_SETUP_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: setupToken, password: first.value }),
        });
        if (response.ok) {
          setupToken = null;
          finish(await response.json());
          return;
        }
        if (response.status === 400) {
          const refused = await response.json().catch(() => ({}));
          message.textContent = passwordProblemText(refused.problem);
        } else if (response.status === 401) {
          // Used, replaced or older than 10 minutes: sign in instead.
          setupToken = null;
          dialog.close();
          dialog.remove();
          showSignInDialog({ reason: "SETUP_LINK_INVALID", hostname: body.hostname }, done);
          return;
        } else {
          message.textContent = t("signIn.failed");
        }
      } catch (err) {
        message.textContent = errorMessage(err);
      }
      submit.disabled = false;
    });
    dialog.append(form);
  } else if (body.reason === "NO_PASSWORD" || body.reason === "PASSWORD_FILE_INVALID") {
    heading.textContent = t("signIn.noPasswordHeading");
    message.textContent = t(`signIn.reason.${body.reason}`);
    const command = setupLinkCommands();
    const again = document.createElement("button");
    again.type = "button";
    again.textContent = t("signIn.checkAgain");
    again.autofocus = true;
    again.addEventListener("click", () => {
      dialog.close();
      dialog.remove();
      done();
    });
    dialog.append(command, again);
  } else {
    heading.textContent = t("signIn.heading");
    message.textContent = body.reason === "LOGIN_REQUIRED" ? "" : t(`signIn.reason.${body.reason}`);
    const form = document.createElement("form");
    const user = document.createElement("input");
    user.type = "text";
    user.name = "username";
    user.autocomplete = "username";
    user.value = username;
    user.readOnly = true;
    const password = authPasswordInput("current-password", "password");
    password.autofocus = true;
    const submit = document.createElement("button");
    submit.type = "submit";
    submit.textContent = t("signIn.submit");
    form.append(authField("signIn.username", user), authField("signIn.password", password), submit);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const response = await fetch(ADMIN_LOGIN_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: password.value }),
        });
        if (response.ok) {
          finish(await response.json());
          return;
        }
        if (response.status === 429) {
          message.textContent = t("signIn.wait", { secs: String(retryAfterSecs(response)) });
        } else if (response.status === 401) {
          const refused = await signInRequiredBody(response);
          message.textContent = refused && refused.reason !== "LOGIN_REQUIRED"
            ? t(`signIn.reason.${refused.reason}`)
            : t("signIn.reason.WRONG_PASSWORD");
          password.value = "";
        } else {
          message.textContent = t("signIn.failed");
        }
      } catch (err) {
        message.textContent = errorMessage(err);
      }
      submit.disabled = false;
      password.focus();
    });
    dialog.append(form);
  }
  document.body.appendChild(dialog);
  dialog.showModal();
}

// T-323: the page can't know the data folder, so it names the packages' own.
const SETUP_LINK_COMMANDS = [
  ["signIn.commandLinux", "sudo dnsqb-service admin setup-link --data-dir /var/lib/dns-quorum-filter"],
  ["signIn.commandWindows", '& "$env:ProgramFiles\\DNS Quorum Filter Server\\dnsqb-service.exe" admin setup-link --data-dir "$env:ProgramData\\dns-quorum-filter"'],
];

function syncAccessCommands() {
  const slot = document.getElementById("access-setup-commands");
  if (slot && slot.dataset.locale !== CURRENT_LOCALE) {
    slot.dataset.locale = CURRENT_LOCALE;
    slot.replaceChildren(setupLinkCommands());
  }
}

function setupLinkCommands() {
  const box = document.createElement("div");
  box.className = "sign-in-commands";
  SETUP_LINK_COMMANDS.forEach(([labelKey, text]) => {
    const label = document.createElement("p");
    label.textContent = t(labelKey);
    const command = document.createElement("code");
    command.className = "sign-in-command";
    command.translate = false;
    command.dir = "ltr";
    command.textContent = text;
    box.append(label, command);
  });
  return box;
}

const ADMIN_LOGIN_URL = "/admin/login";
const ADMIN_SETUP_URL = "/admin/setup";

// WCAG 2.2.1: two minutes before the session ends, say so; an idle end can be
// pushed back, the 8-hour end cannot.
const sessionNotice = document.getElementById("session-notice");
const signOutButton = document.getElementById("sign-out-btn");

function renderSessionControls() {
  // A desktop session ends with the service or after 12 hours; the tray
  // opens a new one, so there is nothing to sign out of or extend.
  signOutButton.hidden = currentSession === null || currentSession.desktop === true;
  if (!currentSession || currentSession.desktop === true) {
    sessionNotice.hidden = true;
    return;
  }
  const now = Date.now();
  const idleEnd = currentSession.lastWrite + currentSession.idleMs;
  const end = Math.min(idleEnd, currentSession.endsAt);
  const left = end - now;
  if (left > SESSION_WARN_MS) {
    sessionNotice.hidden = true;
    return;
  }
  const minutes = String(Math.max(1, Math.ceil(left / 60000)));
  sessionNotice.textContent = "";
  const text = document.createElement("span");
  const extendable = idleEnd < currentSession.endsAt;
  text.textContent = t(extendable ? "session.endingIdle" : "session.endingMax", { minutes });
  sessionNotice.appendChild(text);
  if (extendable) {
    const stay = document.createElement("button");
    stay.type = "button";
    stay.textContent = t("session.stay");
    stay.addEventListener("click", async () => {
      stay.disabled = true;
      try {
        await adminFetch("/admin/session/extend", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
      } catch (_err) {
        // The next status answer shows the service state.
      }
      renderSessionControls();
    });
    sessionNotice.appendChild(stay);
  }
  sessionNotice.hidden = false;
}

setInterval(renderSessionControls, 15000);

signOutButton.addEventListener("click", async () => {
  signOutButton.disabled = true;
  try {
    await adminFetch(
      "/admin/logout",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" },
      { signInOnRefusal: false },
    );
  } catch (_err) {
    // Signed out here either way; the session ends on its own.
  }
  forgetSession();
  window.location.reload();
});

// The event stream with a session: EventSource cannot send the token, so
// the same `text/event-stream` is read with fetch. Same surface as the
// EventSource connectEvents() uses (addEventListener, close, readyState).
const STREAM_BUFFER_MAX = 1024 * 1024;

class FetchEventSource {
  constructor(url) {
    this.readyState = 0;
    this.listeners = {};
    this.controller = new AbortController();
    this.read(url);
  }

  addEventListener(type, handler) {
    (this.listeners[type] = this.listeners[type] || []).push(handler);
  }

  emit(type, data) {
    (this.listeners[type] || []).forEach((handler) => handler({ type, data }));
  }

  close() {
    this.readyState = 2;
    this.controller.abort();
  }

  async read(url) {
    let ended = false;
    try {
      const headers = currentSession ? { Authorization: `Bearer ${currentSession.token}` } : {};
      const response = await fetch(url, { headers, signal: this.controller.signal });
      if (!response.ok || !response.body) {
        // 401: the poll that takes over asks for a sign-in.
        ended = true;
      } else {
        this.readyState = 1;
        this.emit("open");
        const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
        let buffer = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) {
            ended = true;
            break;
          }
          buffer += value;
          let end = buffer.indexOf("\n\n");
          while (end >= 0) {
            const frame = buffer.slice(0, end);
            buffer = buffer.slice(end + 2);
            let type = "message";
            const data = [];
            frame.split("\n").forEach((line) => {
              if (line.startsWith("event:")) {
                type = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                data.push(line.slice(5).replace(/^ /, ""));
              }
            });
            this.emit(type, data.join("\n"));
            end = buffer.indexOf("\n\n");
          }
          if (buffer.length > STREAM_BUFFER_MAX) {
            break;
          }
        }
      }
    } catch (_err) {
      // Network failure: CONNECTING below, like EventSource.
    }
    if (this.readyState === 2) {
      return;
    }
    // A stream the service ended (sign-out, session over, shutdown) is
    // CLOSED: the poll's answer says which, not a guess here.
    this.readyState = ended ? 2 : 0;
    this.emit("error");
  }
}

function openEventStream(url) {
  return currentSession !== null ? new FetchEventSource(url) : new EventSource(url);
}

// The server edition has no tray and no removal route: its card and link go;
// the password card comes. The browser card goes too: its 127.0.0.1 address
// would name the admin's own PC, not the server (network DoH is batch 6).
function applyEdition() {
  const server = serverEdition();
  document.getElementById("browser-setup-body").hidden = server;
  document.getElementById("lan-body").hidden = !server;
  document.getElementById("danger-zone-body").hidden = server;
  document.getElementById("uninstall-jump-row").hidden = server;
  document.getElementById("access-body").hidden = !server;
  syncAccessCommands();
  syncSelftest();
  renderEditionName();
}

const accessForm = document.getElementById("access-form");
const accessResult = document.getElementById("access-result");
accessForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const current = document.getElementById("access-current");
  const fresh = document.getElementById("access-new");
  const repeat = document.getElementById("access-repeat");
  const submit = document.getElementById("access-submit");
  accessResult.textContent = "";
  if (fresh.value !== repeat.value) {
    accessResult.textContent = t("signIn.mismatch");
    return;
  }
  submit.disabled = true;
  try {
    const response = await adminFetch("/admin/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current: current.value, new: fresh.value }),
    });
    if (response.ok) {
      saveSession(await response.json());
      accessForm.reset();
      accessResult.textContent = t("access.saved");
    } else if (response.status === 403) {
      accessResult.textContent = t("access.wrongCurrent");
      current.value = "";
    } else if (response.status === 429) {
      accessResult.textContent = t("signIn.wait", { secs: String(retryAfterSecs(response)) });
    } else if (response.status === 400) {
      const refused = await response.json().catch(() => ({}));
      accessResult.textContent = passwordProblemText(refused.problem);
    } else {
      accessResult.textContent = t("signIn.failed");
    }
  } catch (err) {
    accessResult.textContent = errorMessage(err);
  }
  submit.disabled = false;
});

// Lists only SUPPORTED_LOCALES - deliberately not a broader "every language"
// list: a selector entry for a locale with no dictionary would silently snap
// back to English the moment it's picked (Три Б - never offer a choice that
// isn't real). 2026-09-19, direct user request: every entry names itself in
// its OWN language (autonym) - Intl.DisplayNames([code]), never
// CURRENT_LOCALE - the same principle Wikipedia's own interlanguage picker
// uses ("Deutsch", "日本語", never translated into the reader's current
// language). This is deliberately the ONE picker in this file that works
// this way - GeoIP/ccTLD country names stay CURRENT_LOCALE-translated
// (user confirmed 2026-09-19, DECISIONS.md) - because translating this
// specific list defeats its own purpose: an admin stuck on a locale they
// can't read must still recognise their own language's name to click their
// way back, which only works if it was never translated away from itself.
// Sorted by the autonym text but WITHOUT a locale argument to
// localeCompare() - that uses the host's own default-locale collation, not
// CLDR root and not CURRENT_LOCALE; once every entry can be in a different
// script, the admin's own CURRENT_LOCALE has no more claim to ordering them
// than any other. In practice this groups scripts into stable, predictable
// clusters (Latin/Cyrillic/Greek/Hebrew/Arabic/Indic/Thai/Korean/Chinese/
// Japanese, verified empirically for all 37 codes, both in Node and live in
// Chrome) that - unlike a CURRENT_LOCALE-keyed sort - don't reshuffle every
// time the admin switches locale.
function populateLocaleSelect() {
  // The switcher's own label/aria-label are translated here too, not left
  // hardcoded - this is the one control an English-speaking user must be
  // able to find before anything else on the page is readable to them.
  localeSwitcherLabel.textContent = t("localeSwitcher.label");
  const entries = SUPPORTED_LOCALES.map((code) => ({
    code,
    name: new Intl.DisplayNames([code], { type: "language" }).of(code),
  }));
  entries.sort((a, b) => a.name.localeCompare(b.name));
  localeSelect.textContent = "";
  for (const { code, name } of entries) {
    const option = document.createElement("option");
    option.value = code;
    // The document's own <html lang> can be a different language entirely
    // (applyDocumentLanguage() below sets it to CURRENT_LOCALE) - without
    // this, a CJK autonym rendered inside e.g. lang="ja" picks up the wrong
    // Han glyph variants for its own script (the same class of bug T-236's
    // own <html lang> fix, right below, already exists to prevent - here
    // per-option, not just once for the whole page).
    option.lang = code;
    option.textContent = name;
    option.selected = code === CURRENT_LOCALE;
    localeSelect.appendChild(option);
  }
}

// T-236: sets both <html lang> and dir, not just dir (advisor-catch on
// closing review) - index.html never had a lang attribute at all, so
// leaving it unset would keep every locale (including CJK, where lang
// drives glyph-variant selection) rendering under the browser's default
// language for screen readers/spellcheck/font shaping. RTL - see
// RTL_LOCALES's own comment. Called from both the bootstrap IIFE and
// setLocale(), same "one place, not duplicated at each call site"
// reasoning as renderTranslatedCards().
function applyDocumentLanguage() {
  document.documentElement.lang = CURRENT_LOCALE;
  document.documentElement.dir = RTL_LOCALES.includes(CURRENT_LOCALE) ? "rtl" : "ltr";
}

// Every card whose render path calls t()/tPlural() through a FIELD_HELP-key
// cardHeading() or HERO_PRESENTATION, OR (Батч 5.3) whose render path calls
// regionLabel()/Intl.DisplayNames and so also depends on CURRENT_LOCALE -
// listed once so the initial-load bootstrap and setLocale() below can't
// drift apart on which cards actually need re-rendering after DICT/locale
// changes. #overrides-body/#cache-config-body/#providers-body/#log-body's
// filter row are each their own fetch/render cycle, off the 2s poll, same
// reasoning as #rating-filter-body (CLAUDE.md) - none of them are otherwise
// reachable from refresh(). #geoip-maxmind-body is the same shape (own
// fetch/render cycle, T-228) and was missing from this list before Батч 5.4
// gave its render path t() calls too (advisor-caught while planning that
// batch: the card would have stayed in the previous language after a live
// locale switch). refreshLog() (with buildLogFilterRow() right before it -
// see its own comment on why order matters) also calls t() since Батч 5.4;
// initBrowserSetup() renders its own text via applyStaticTranslations()
// below (static index.html markup, not a fetch/render cycle).
// retranslateCustomProviderForm() (T-240) is a deliberate exception to
// "every card is its own fetch/render cycle" - it retranslates the custom-
// provider form's cached DOM node in place instead of going through
// refreshProviders()'s render path, because that node is intentionally
// never rebuilt (T-47, in-progress input survives every other re-render
// too) - see its own comment for why.
// T-248: every card here re-renders through the BACKGROUND path, so a locale
// switch keeps typed-but-unsent text and open "?" help (see paint()).
function renderTranslatedCards() {
  applyStaticTranslations();
  rebuildTimeoutCard();
  rebuildPlainDnsCard();
  refresh();
  refreshRatingFilter(BACKGROUND);
  refreshBlocklistBundles(BACKGROUND);
  refreshOverrides(BACKGROUND);
  refreshCacheConfig(BACKGROUND);
  refreshJobs(BACKGROUND);
  refreshMaxmind(BACKGROUND);
  refreshProviders(BACKGROUND);
  retranslateCustomProviderForm();
  refreshGeoip(BACKGROUND);
  refreshCctldBlock(BACKGROUND);
  rebuildLogCard();
}

// A deferred heading rebuild leaves the fields empty, so it refills them.
function rebuildTimeoutCard() {
  renderInBackground(timeoutConfigBody, buildTimeoutConfigHeading, () => {
    rebuildTimeoutCard();
    refresh();
  });
}

// buildLogFilterRow() must run before refreshLog() - see its own comment. A
// busy log card defers both together, never the rows alone.
function rebuildLogCard() {
  if (renderInBackground(logBody, buildLogFilterRow, rebuildLogCard)) {
    refreshLog(BACKGROUND);
  }
}

// Батч 5.4: index.html text that no render function ever rewrites
// (browser-setup prose, the advanced-settings summary, later the danger-zone
// warning and the footer) carries data-i18n="<key>" (textContent),
// data-i18n-html="<key>" (innerHTML - only for a dictionary value that
// legitimately holds inline <code>/<strong>/<a>; the dictionaries are
// first-party include_str! files, not an injection surface) or
// data-i18n-attr="<attr>:<key>". The HTML's own text is en.json's; the
// server already serves it in the page's language (admin_ui::localize_page,
// T-302 - Firefox judges the language from the text it parses, before this
// script runs; data-i18n-initial is that server's alone). This overwrites it
// once the dictionary is ready and
// again on every live locale switch (called from renderTranslatedCards()).
// The footer's licence/attribution links (CC BY 4.0 for DB-IP and CrUX
// require the link and, for DB-IP, the exact "IP Geolocation by DB-IP"
// anchor text - see the comment above <footer id="credits"> in index.html).
// Their hrefs and anchor texts are proper names/licence identifiers, not
// prose, so they live here as constants and reach the translated sentence
// through `{name}` tokens - a translation can reorder or drop the words
// around a link but can never alter or lose the link itself (an
// admin_ui.rs test asserts every locale keeps every token).
const FOOTER_LINK_VARS = (() => {
  const a = (href, text) =>
    `<a href="${href}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  return {
    sapics: a("https://github.com/sapics/ip-location-db", "sapics/ip-location-db"),
    pddl: a("https://opendatacommons.org/licenses/pddl/1-0/", "PDDL 1.0"),
    dbip: a("https://db-ip.com", "IP Geolocation by DB-IP"),
    ccby: a("https://creativecommons.org/licenses/by/4.0/", "CC BY 4.0"),
    maxmind: a("https://www.maxmind.com", "maxmind.com"),
    crux: a("https://developer.chrome.com/docs/crux/", "Chrome UX Report"),
    psl: a("https://publicsuffix.org/", "Public Suffix List"),
    mpl: a("https://mozilla.org/MPL/2.0/", "MPL 2.0"),
  };
})();

function applyStaticTranslations() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-html]").forEach((el) => {
    el.innerHTML = t(el.dataset.i18nHtml, FOOTER_LINK_VARS);
  });
  document.querySelectorAll("[data-i18n-attr]").forEach((el) => {
    const [attr, key] = el.dataset.i18nAttr.split(":");
    el.setAttribute(attr, t(key));
  });
  syncBrowserSetupToggleLabel();
  syncBrowserSetupFold();
  syncAccessCommands();
  syncBrowserFamilyLabel();
  syncUninstallButtonLabel();
  syncSelftest();
}

async function setLocale(requested) {
  const next = resolveLocale(requested);
  try {
    await loadDictionary(next);
  } catch {
    // the fetch failed (service down between page load and this click) -
    // CURRENT_LOCALE/localStorage are deliberately left untouched, so DICT
    // and CURRENT_LOCALE never end up pointing at different locales (the
    // same DICTIONARY_READY.catch() reasoning as bootstrap, applied here).
    // Snap the <select> back to the locale that's actually still loaded.
    populateLocaleSelect();
    return;
  }
  CURRENT_LOCALE = next;
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, CURRENT_LOCALE);
  } catch {
    // per-viewer convenience only, safe to lose (same precedent as
    // BROWSER_SETUP_SEEN_KEY below)
  }
  applyDocumentLanguage();
  populateLocaleSelect();
  renderTranslatedCards();
}

// Native <details><summary> - zero JS beyond construction, keyboard-
// accessible (Enter/Space) out of the box, works on touch where a
// hover-only tooltip wouldn't (T-159's own two options, this is #1).
// Help text is authored in UI-SPEC.md §3.8 and shipped as ui/i18n/{uk,en}.json's
// `fieldHelp.*` keys - this function is a lookup, not a second source of truth.
function helpDetails(key, topic) {
  const details = document.createElement("details");
  details.className = "field-help";
  details.dataset.stateKey = `help:${key}`;
  const summary = document.createElement("summary");
  summary.textContent = "?";
  // UX-2 (WCAG 2.4.6): "Help: <card>" - a bare "Help" ×11 is ambiguous.
  summary.setAttribute("aria-label", topic ? `${t("common.helpAriaLabel")}: ${topic}` : t("common.helpAriaLabel"));
  const text = document.createElement("p");
  text.textContent = t(`fieldHelp.${key}`);
  details.appendChild(summary);
  details.appendChild(text);
  return details;
}

// `<h2>` only permits phrasing content - nesting a `<details>` (flow
// content) inside one is invalid HTML; browsers silently recover (verified
// in Chrome) but that's "true by observed behavior," not provable from the
// markup, and Firefox is a first-class target here (scenario 12). Returns
// a flex row with the heading and the help toggle as siblings instead.
function cardHeading(text, helpKey) {
  const row = document.createElement("div");
  row.className = "card-heading-row";
  const heading = document.createElement("h2");
  heading.textContent = text;
  row.appendChild(heading);
  row.appendChild(helpDetails(helpKey, text));
  return row;
}

// UX-2: every armed two-click confirm disarms the same way - Escape, or focus
// leaving the armed button - never on a timer (the old 4 s window was too
// short for screen-reader and switch users, WCAG 2.2.1).
function disarmOnLeave(button, disarm) {
  button.addEventListener("blur", disarm);
  button.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      disarm();
    }
  });
}

// UX-2 (WCAG 2.4.3 / 3.3.4): a confirm row that replaces or follows the
// control the user just used takes focus on its question, so a screen-reader
// user hears what is being asked instead of a silent "not checked"; its
// Cancel hands focus back to the control it came from (focusIfPresent).
function announceConfirm(notice) {
  notice.tabIndex = -1;
  notice.focus({ preventScroll: false });
}
function focusIfPresent(el) {
  if (el && typeof el.focus === "function") {
    el.focus({ preventScroll: true });
  }
}

// UX-2 (WCAG 2.4.3): a re-render replaces the DOM under the focused control,
// which drops focus to <body>. keepFocus() notes which control had focus by
// a structural key (rebuilt nodes are new objects) and refocuses its
// successor - the nth control with the same key, as before the render.
const FOCUSABLE = 'button, input, select, textarea, a[href], summary, [role="checkbox"]';
function focusKey(el) {
  if (el.id) {
    return `#${el.id}`;
  }
  // A partial category switch (span role=checkbox) turns into a real checkbox
  // once activated - same label, so focus follows it across the swap.
  if (el.matches('[role="checkbox"], input[type="checkbox"]') && el.getAttribute("aria-label")) {
    return `switch|${el.getAttribute("aria-label")}`;
  }
  const choice = el.type === "checkbox" || el.type === "radio" ? el.value : "";
  const text = el.matches("button, summary, a") ? el.textContent.trim().slice(0, 60) : "";
  return [el.tagName, el.name || "", choice, el.getAttribute("aria-label") || "", text].join("|");
}
function keepFocus(render) {
  const active = document.activeElement;
  if (!active || active === document.body || typeof active.matches !== "function" || !active.matches(FOCUSABLE)) {
    render();
    return;
  }
  const key = focusKey(active);
  const before = Array.from(document.querySelectorAll(FOCUSABLE)).filter((el) => focusKey(el) === key);
  const index = Math.max(0, before.indexOf(active));
  render();
  if (document.body.contains(active)) {
    return;
  }
  const after = Array.from(document.querySelectorAll(FOCUSABLE)).filter((el) => focusKey(el) === key);
  const target = after[Math.min(index, after.length - 1)];
  if (target) {
    target.focus({ preventScroll: true });
  }
}

// T-277 / T-248: a re-render nobody asked for (a locale switch; the server
// push in a later commit) must not wipe what the user is in the middle of.
// Such renders go through paint(container, BACKGROUND, ...). A card is busy
// while focus sits in one of its text fields or selects (a checkbox or radio
// saves on change, so focus left on one is not editing), or while it shows
// unsaved local state: an element marked [data-pending] that is not hidden
// (picked but unsaved codes, an armed confirm, an expanded log row). An open
// combobox menu needs no mark - it is open only while its input has focus.
// A busy card's render waits until a focusout/click/keyup inside it finds
// the card idle, and then re-fetches rather than painting the data it was
// held with (a user action may have rendered fresher data meanwhile). An
// idle card renders at once but keeps text typed into its fields and its
// open "?" help. Any other mode - a user action, or the Event a refreshX
// listener receives - renders straight away: its result must replace the
// DOM, typed text included.
const BACKGROUND = Symbol("background");
const FIELD_SELECTOR = "input, select, textarea";
const deferredRenders = new Map();

function cardBusy(container) {
  const active = document.activeElement;
  if (
    document.hasFocus() &&
    active &&
    container.contains(active) &&
    active.matches(FIELD_SELECTOR) &&
    active.type !== "checkbox" &&
    active.type !== "radio"
  ) {
    return true;
  }
  // Text being selected (to copy a domain or a number) would vanish.
  const selection = document.getSelection();
  if (selection && !selection.isCollapsed && container.contains(selection.anchorNode)) {
    return true;
  }
  return Array.from(container.querySelectorAll("[data-pending]")).some((el) => !el.hidden);
}

// Only fields the user typed into (marked by watchCard) are carried over - a
// field still showing the server's value must take the new server value.
function captureCardState(container) {
  const fields = new Map();
  container.querySelectorAll(FIELD_SELECTOR).forEach((el) => {
    const key = el.id || el.name;
    if (key && el.dataset.edited && el.type !== "checkbox" && el.type !== "radio") {
      fields.set(key, el.value);
    }
  });
  const open = new Set();
  container.querySelectorAll("details[data-state-key]").forEach((el) => {
    if (el.open) {
      open.add(el.dataset.stateKey);
    }
  });
  return { fields, open };
}

function restoreCardState(container, saved) {
  container.querySelectorAll(FIELD_SELECTOR).forEach((el) => {
    const key = el.id || el.name;
    if (!key || !saved.fields.has(key)) {
      return;
    }
    const value = saved.fields.get(key);
    if (el.matches("select") && !Array.from(el.options).some((opt) => opt.value === value)) {
      return;
    }
    el.value = value;
    el.dataset.edited = "1";
  });
  container.querySelectorAll("details[data-state-key]").forEach((el) => {
    if (saved.open.has(el.dataset.stateKey)) {
      el.open = true;
    }
  });
}

// Returns false when the render was deferred.
function renderInBackground(container, render, refetch) {
  if (cardBusy(container)) {
    deferredRenders.set(container, refetch);
    return false;
  }
  deferredRenders.delete(container);
  const saved = captureCardState(container);
  render();
  restoreCardState(container, saved);
  return true;
}

function paint(container, mode, render, refetch) {
  if (mode === BACKGROUND) {
    keepFocus(() => renderInBackground(container, render, refetch));
  } else {
    keepFocus(render);
  }
}

// Called once per card container at bootstrap (the containers outlive every
// render, so delegated listeners survive re-renders).
function watchCard(container) {
  container.addEventListener("input", (event) => {
    if (event.target && event.target.dataset) {
      event.target.dataset.edited = "1";
    }
  });
  const flush = () =>
    // After the event's own handlers ran: a click that hides the confirm row
    // has to land before the card is re-checked.
    setTimeout(() => {
      const refetch = deferredRenders.get(container);
      if (refetch && !cardBusy(container)) {
        deferredRenders.delete(container);
        refetch();
      }
    }, 0);
  ["focusout", "click", "keyup"].forEach((type) => container.addEventListener(type, flush));
  // A selection cleared by a click elsewhere fires nothing inside the card.
  document.addEventListener("selectionchange", flush);
}

// T-176 / T-204: the basic view's one large element. The decisive priority
// ladder (watchdog > offline > paused > 0-voters > cert) moved to the server
// (admin.rs::compute_hero_state, finding 3-B) and arrives as
// `status.hero_state`; this file only maps that enum to presentation. The one
// case the server can't report is its own unreachability - when the
// /admin/status fetch itself fails, renderError() renders SERVICE_UNREACHABLE
// directly.
// T-151 Батч 5.2: `state`/`detail` text now lives in ui/i18n/{uk,en}.json under
// `hero.<KEY>.state`/`hero.<KEY>.detail` - this object keeps only the structural,
// non-textual fields (`cls`, `action`), looked up by heroPresentation() below.
const HERO_PRESENTATION = {
  SERVICE_UNREACHABLE: { cls: "is-bad" },
  WATCHDOG_GAVE_UP: { cls: "is-bad" },
  WATCHDOG_RESTARTING: { cls: "is-warn" },
  OFFLINE: { cls: "is-warn" },
  PAUSED: { cls: "is-warn" },
  CONSENT_REQUIRED: { cls: "is-warn", action: "grant-consent" },
  NO_PROVIDERS: { cls: "is-bad" },
  PLAIN_DNS_BIND_FAILED: { cls: "is-warn" },
  CERT_NOT_TRUSTED: { cls: "is-bad", action: "install-cert" },
  FILTERS_DEGRADED: { cls: "is-warn" },
  CERT_UNKNOWN: { cls: "is-warn" },
  PROTECTED: { cls: "is-ok" },
};

// Map `status.hero_state` to {cls,state,detail,action?}. The only
// presentation logic left here: the PROTECTED detail gains the blocked count
// (a number the server already sends in `stats`, formatted client-side).
function heroPresentation(heroState, stats) {
  const key = HERO_PRESENTATION[heroState] ? heroState : "SERVICE_UNREACHABLE";
  const base = HERO_PRESENTATION[key];
  const blocked = stats ? stats.blocked : 0;
  let detail =
    key === "PROTECTED" && blocked > 0
      ? t("hero.PROTECTED.detailWithBlocked", { blocked })
      : tEdition(`hero.${key}.detail`);
  // T-305 batch 3c: with port 53 on, a dead service also means no DNS for
  // the programs pointed at 127.0.0.1 - from the last status that said so.
  if ((key === "SERVICE_UNREACHABLE" || key === "WATCHDOG_GAVE_UP") && plainDnsOn()) {
    detail = `${detail} ${t("plainDns.serviceDownNote")}`;
  }
  // T-298: the blocked count leads to those rows, as the stats card's does.
  const action = key === "PROTECTED" && blocked > 0 ? "show-blocked" : base.action;
  return { ...base, action, blocked, state: t(`hero.${key}.state`), detail };
}

// T-296: the state is told by shape too, not only colour and word
// (mockups/gui-dashboard.html): shield + tick, shield + cross, circle + "!".
const SHIELD = "M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z";
const HERO_MARK = {
  "is-ok": [SHIELD, "M9 12l2 2 4-4"],
  "is-bad": [SHIELD, "M9 9l6 6M15 9l-6 6"],
  "is-warn": ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M12 8v4M12 16h.01"],
};
const SVG_NS = "http://www.w3.org/2000/svg";
function heroMarkIcon(cls) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "20");
  svg.setAttribute("height", "20");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.4");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("focusable", "false");
  (HERO_MARK[cls] || []).forEach((d) => {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  });
  return svg;
}

// ARCH-04: the server sends an absolute time (stats.last_query_unix_ms), so an
// idle status stays unchanged and pushes nothing; the age is worked out here
// and refreshed by a 30 s timer. Kept out of renderProtectionHero's signature
// so the hero's button keeps focus while the age ticks. `undefined` = no
// status yet (or the service is unreachable), `null` = empty log window.
let lastQueryUnixMs;

function lastQueryText(unixMs) {
  if (unixMs === null) {
    return tEdition("hero.lastQuery.none");
  }
  const minutes = Math.max(0, Math.floor((Date.now() - unixMs) / 60000));
  const rtf = new Intl.RelativeTimeFormat(CURRENT_LOCALE, { numeric: "auto" });
  let when;
  if (minutes < 60) {
    when = rtf.format(-minutes, "minute");
  } else if (minutes < 1440) {
    when = rtf.format(-Math.floor(minutes / 60), "hour");
  } else {
    when = rtf.format(-Math.floor(minutes / 1440), "day");
  }
  return tEdition("hero.lastQuery.template", { when });
}

// T-305 batch 3c: "the browser is connected" counts DoH only - with port 53
// on, every program's queries are in the all-transport field. Schema < 13
// has no DoH-only field, and no port 53 either.
const DOH_STATS_SINCE_SCHEMA = 13;
function browserLastQuery(status) {
  if (!status.stats) {
    return null;
  }
  // T-323: a server's clients are the network's devices, mostly on port 53.
  if (status.edition === "SERVER") {
    return status.stats.last_query_unix_ms ?? null;
  }
  const field =
    (status.schema_version || 0) >= DOH_STATS_SINCE_SCHEMA
      ? status.stats.last_doh_query_unix_ms
      : status.stats.last_query_unix_ms;
  return field ?? null;
}

function renderLastQuery(unixMs) {
  lastQueryUnixMs = unixMs;
  // T-321: "last query: this minute" under a "your browser can't connect"
  // hero reads as a contradiction (the query came from a client that
  // accepted the certificate some other way).
  if (unixMs === undefined || (heroCertMissing && typeof unixMs === "number")) {
    heroLastQuery.hidden = true;
    return;
  }
  const text = lastQueryText(unixMs);
  if (heroLastQuery.textContent !== text) {
    heroLastQuery.textContent = text;
  }
  // UX-3: "no query yet" is the one sign the browser is not pointed here.
  heroLastQuery.classList.toggle("is-warn", unixMs === null);
  heroLastQuery.hidden = false;
  // Not while the user is working in the card: folding would drop their focus.
  const setupCard = document.getElementById("browser-setup-content");
  const userInSetup = setupCard && setupCard.contains(document.activeElement);
  if (typeof unixMs === "number" && !browserSeenConnected && !userInSetup) {
    browserSeenConnected = true;
    syncBrowserSetupFold();
  }
}

// UX-3: the setup card stays open until a browser has sent a query, then
// folds to one line. Latched for the page's life, so clearing the log does
// not reopen it; the user's own unfold/fold wins over both.
let browserSeenConnected = false;
let browserSetupUserFolded = null;
let heroCertMissing = false;
function syncBrowserSetupFold() {
  const lineText = document.getElementById("browser-setup-connected-text");
  if (lineText) {
    lineText.textContent = t(heroCertMissing ? "browserSetup.connectedNoCert" : "browserSetup.connected");
  }
  const line = document.getElementById("browser-setup-connected");
  const content = document.getElementById("browser-setup-content");
  const unfold = document.getElementById("browser-setup-unfold");
  if (!line || !content || !unfold) {
    return;
  }
  const folded = browserSetupUserFolded ?? browserSeenConnected;
  line.hidden = !browserSeenConnected;
  content.hidden = folded;
  unfold.setAttribute("aria-expanded", String(!folded));
  unfold.textContent = folded ? t("browserSetup.unfold") : t("browserSetup.fold");
}

setInterval(() => {
  if (lastQueryUnixMs !== undefined) {
    renderLastQuery(lastQueryUnixMs);
  }
  refreshBlocklistAges();
}, 30000);

// T-243: Windows registers the autostart task only after the first launch,
// and a user can switch it off in Settings, which the app cannot undo. A row
// appears only while it is off; policy-disabled gets no Settings link (the
// user can't change it there). ENABLED/UNKNOWN show nothing.
function renderStartupTask(view) {
  let key = null;
  if (view === "DISABLED") {
    key = "disabled";
  } else if (view === "DISABLED_BY_POLICY") {
    key = "disabledByPolicy";
  }
  const signature = key === null ? "" : `${key}|${CURRENT_LOCALE}`;
  if (startupTaskRow.dataset.rendered === signature) {
    return;
  }
  startupTaskRow.dataset.rendered = signature;
  startupTaskRow.textContent = "";
  if (key === null) {
    return;
  }
  const box = document.createElement("div");
  box.className = "notice warn";
  box.textContent = t(`startupTask.${key}`);
  if (key === "disabled") {
    box.appendChild(document.createTextNode(" "));
    const link = document.createElement("a");
    link.href = "ms-settings:startupapps";
    link.textContent = t("startupTask.openSettings");
    box.appendChild(link);
  }
  startupTaskRow.appendChild(box);
}

// UX-2 (WCAG 4.1.3): speak a change of protection state through the hidden
// #hero-announce status node - only when the state itself changes (not its
// detail, which carries a count), and never for the first render (the page
// is being read from the top then anyway).
const heroAnnounce = document.getElementById("hero-announce");
let lastHeroAnnounceKey = null;
// T-298: a failure that only rewrote a button's label went unheard by a
// screen reader; the hero's status node says it too.
function announceStatus(text) {
  if (heroAnnounce) {
    heroAnnounce.textContent = text;
  }
}

function announceHeroChange(state) {
  const key = `${state.cls}|${state.state}`;
  if (heroAnnounce && lastHeroAnnounceKey !== null && key !== lastHeroAnnounceKey) {
    heroAnnounce.textContent = `${state.state}. ${state.detail}`;
  }
  lastHeroAnnounceKey = key;
}

function renderProtectionHero(state) {
  // T-277: status frames arrive about once a second; an unchanged hero is
  // left alone so focus on its button (or a click mid-install) survives.
  const signature = [state.cls, state.state, state.detail, state.action, CURRENT_LOCALE].join("|");
  if (protectionHero.dataset.rendered === signature) {
    return;
  }
  protectionHero.dataset.rendered = signature;
  announceHeroChange(state);
  protectionHero.textContent = "";
  const box = document.createElement("div");
  box.className = `hero ${state.cls}`;
  const head = document.createElement("div");
  head.className = "hero-headline";
  const mark = document.createElement("span");
  mark.className = "hero-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.appendChild(heroMarkIcon(state.cls));
  const label = document.createElement("span");
  label.className = "hero-state";
  label.textContent = state.state;
  head.appendChild(mark);
  head.appendChild(label);
  box.appendChild(head);
  const detail = document.createElement("p");
  detail.className = "hero-detail";
  detail.textContent = state.detail;
  box.appendChild(detail);
  // T-188: the "install the local cert" hero carries its own action button
  // (same-origin POST, no CSP change). Built via DOM methods, like the
  // override editor below.
  if (state.action === "install-cert") {
    const action = document.createElement("button");
    action.type = "button";
    action.className = "hero-action";
    action.textContent = t("hero.installCertButton");
    action.addEventListener("click", () => installCertFromHero(action));
    box.appendChild(action);
  }
  if (state.action === "grant-consent") {
    const action = document.createElement("button");
    action.type = "button";
    action.className = "hero-action";
    action.textContent = t("hero.grantConsentButton");
    action.addEventListener("click", () => grantConsentFromHero(action));
    box.appendChild(action);
    box.appendChild(privacyPolicyLink());
  }
  if (state.action === "show-blocked") {
    const action = document.createElement("button");
    action.type = "button";
    action.className = "link-button hero-log-link";
    action.textContent = t("app.statBlockedShow", { count: state.blocked });
    action.addEventListener("click", () => {
      showBlockedInLog(true);
      logBody.scrollIntoView({ block: "start" });
    });
    box.appendChild(action);
  }
  protectionHero.appendChild(box);
}

// --- T-286: consent to send domains to the providers (#consent-control) ---
// Granting lives in the CONSENT_REQUIRED hero; this row, under the fan-out
// line, shows that consent is given and withdraws it behind the same
// two-step confirm as the master switch. Rendered from the status frames, so
// it skips identical frames (focus) and never rebuilds an open confirm.
const consentControl = document.getElementById("consent-control");

// The public privacy policy, in the page's language where one exists.
function privacyPolicyLink() {
  const link = document.createElement("a");
  link.className = "consent-policy";
  link.href = CURRENT_LOCALE === "uk"
    ? "https://user137.github.io/dns-quorum-filter/uk/privacy.html"
    : "https://user137.github.io/dns-quorum-filter/privacy.html";
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = t("consent.privacyPolicyLink");
  return link;
}
let consentConfirmOpen = false;
// A grant that did not reach the disk (said once, until consent changes). An
// unsaved withdrawal is not latched here: the service reports it in every
// status frame (`consent_storage`), so a reload or a second tab
// still says it.
let consentNotSaved = null;
let consentError = null;

async function postConsent(granted) {
  const response = await adminFetch("/admin/consent", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ granted }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function renderConsentControl(status) {
  if (!consentControl || consentConfirmOpen) {
    return;
  }
  const given = status.domain_sharing_consent !== "not_given";
  const unsaved = !given && status.consent_storage === "withdrawal_unsaved";
  if (!given) {
    consentNotSaved = null; // consent changed since that grant; the note is stale
  }
  const signature = [given, unsaved, consentNotSaved || "", consentError || "", CURRENT_LOCALE].join("|");
  if (consentControl.dataset.rendered === signature) {
    return;
  }
  consentControl.dataset.rendered = signature;
  keepFocus(() => buildConsentControl(given, unsaved));
}

async function withdrawConsent() {
  try {
    const status = await postConsent(false);
    consentNotSaved = null;
    consentError = null;
    render(status);
    // The row empties without consent; the hero's grant button takes focus.
    focusIfPresent(protectionHero.querySelector(".hero-action"));
  } catch (err) {
    consentError = err.message;
    if (lastStatus) {
      renderConsentControl(lastStatus);
    }
  }
}

function buildConsentControl(given, unsaved) {
  consentControl.textContent = "";
  const note = unsaved ? "consent.withdrawNotSaved" : consentNotSaved;
  if (note) {
    const notice = document.createElement("div");
    notice.className = "notice warn";
    notice.setAttribute("role", "status");
    notice.textContent = t(note);
    consentControl.appendChild(notice);
  }
  if (consentError) {
    const err = document.createElement("div");
    err.className = "override-error";
    err.setAttribute("role", "status");
    err.textContent = consentError;
    consentControl.appendChild(err);
  }
  if (!given) {
    if (unsaved) {
      // Already withdrawn live: saving again needs no confirm, and the only
      // other button on the page (the hero's) would grant consent instead.
      const retry = document.createElement("button");
      retry.type = "button";
      retry.className = "link-button";
      retry.id = "consent-withdraw-retry";
      retry.textContent = t("consent.withdrawButton");
      retry.addEventListener("click", () => {
        retry.disabled = true;
        withdrawConsent();
      });
      consentControl.appendChild(retry);
    }
    return;
  }
  const line = document.createElement("p");
  line.className = "consent-line";
  line.textContent = t("consent.givenLine");
  const withdraw = document.createElement("button");
  withdraw.type = "button";
  withdraw.className = "link-button";
  withdraw.id = "consent-withdraw";
  withdraw.textContent = t("consent.withdrawButton");
  line.appendChild(document.createTextNode(" "));
  line.appendChild(withdraw);
  line.appendChild(document.createTextNode(" · "));
  line.appendChild(privacyPolicyLink());
  consentControl.appendChild(line);

  const confirm = document.createElement("div");
  confirm.hidden = true;
  const notice = document.createElement("div");
  notice.className = "notice warn";
  confirm.appendChild(notice);
  const row = document.createElement("div");
  row.className = "rf-confirm-row";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = t("common.cancel");
  const go = document.createElement("button");
  go.type = "button";
  go.className = "rf-confirm";
  go.textContent = t("consent.withdrawConfirmButton");
  row.appendChild(cancel);
  row.appendChild(go);
  confirm.appendChild(row);
  consentControl.appendChild(confirm);

  const close = (refocus) => {
    confirm.hidden = true;
    consentConfirmOpen = false;
    if (refocus) {
      focusIfPresent(withdraw);
    }
  };
  withdraw.addEventListener("click", () => {
    // Read at click time: port 53 may have been switched on after this control was built.
    notice.textContent = plainDnsOn()
      ? `${tEdition("consent.withdrawConfirm")} ${t("plainDns.consentNote")}`
      : tEdition("consent.withdrawConfirm");
    confirm.hidden = false;
    consentConfirmOpen = true;
    announceConfirm(notice);
  });
  cancel.addEventListener("click", () => close(true));
  confirm.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      close(true);
    }
  });
  // Same as every other two-step confirm: leaving it disarms it.
  confirm.addEventListener("focusout", (event) => {
    if (!document.hasFocus()) {
      return; // another window took focus; the confirm stays where it was
    }
    if (!confirm.hidden && !confirm.contains(event.relatedTarget)) {
      close(false);
    }
  });
  go.addEventListener("click", () => {
    go.disabled = true;
    close(false);
    withdrawConsent();
  });
}

// T-286: the CONSENT_REQUIRED hero's button. A grant that did not reach the
// disk is safe (the next restart only asks again), but it is still said.
async function grantConsentFromHero(button) {
  button.disabled = true;
  try {
    const status = await postConsent(true);
    consentNotSaved = status.persisted ? null : "consent.grantNotSaved";
    consentError = null;
    render(status);
    // The hero change is announced; keep focus off <body> when a next step exists.
    focusIfPresent(protectionHero.querySelector(".hero-action"));
  } catch (_err) {
    button.disabled = false;
    button.textContent = t("hero.grantConsentFailedLabel");
    announceStatus(t("hero.grantConsentFailedLabel"));
  }
}

// T-188: POST /admin/install-cert, then re-render. On failure, point the user
// at the tray item (which surfaces the certutil error in a dialog) rather than
// trying to show it here. T-204/T-211: the route pokes the server's cert-trust
// cache synchronously, so the very next refresh() (2s poll or the one below)
// shows the flipped hero - no separate cert fetch needed.
async function installCertFromHero(button) {
  button.disabled = true;
  button.textContent = t("hero.installingLabel");
  try {
    const response = await adminFetch("/admin/install-cert", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (!response.ok) {
      throw await responseError(response);
    }
    await refresh();
  } catch (_err) {
    button.disabled = false;
    // Kept until the next attempt (UX-2): a 4 s flash was gone before a
    // screen reader or a slow reader got to it; a click retries.
    button.textContent = t("hero.installFailedLabel");
    announceStatus(t("hero.installFailedLabel"));
  }
}

async function getStatus() {
  const response = await adminFetch("/admin/status");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

/// Sends a full `AdminConfigUpdate`. The DTO is a full replace (no partial
/// patch), so every field it carries -- `timeout_mode` and, since T-155,
/// `serve_baseline_when_filters_unreachable` -- must be present. Both config
/// controls live in the same card and are read straight off the DOM here.
async function applyCurrentConfig() {
  const selectedMode = document.querySelector(
    'input[name="timeout-mode"]:checked',
  );
  const baselineFallback = document.getElementById("baseline-fallback-toggle");
  const body = {
    timeout_mode: selectedMode ? selectedMode.value : "fail_open",
    serve_baseline_when_filters_unreachable: baselineFallback
      ? baselineFallback.checked
      : false,
  };
  const response = await adminFetch("/admin/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// T-155 / T-47: a config change that live-applies but fails to persist to
// resolver_config.toml must stay visible, not be wiped by the next 2s status
// poll (whose `persisted` is always true). Latched here, cleared on the next
// successful apply.
let configPersistFailed = false;

// T-250: the last failed apply, as a thunk so a locale switch re-translates it;
// kept until the next successful apply, like configPersistFailed.
let configApplyError = null;
let lastStatus = null;

// T-228: a read-only cache of status.network for the two cards that fetch
// their own data off the 2s poll (#rating-filter-body, #geoip-maxmind-body)
// and so never see it directly - updated by render() on every poll tick.
// Used only to disable/explain controls that need a live network fetch to
// do anything (a fresh bubble zone, the MaxMind save-time probe), never to
// gate anything that only reads/writes local config.
let lastNetworkStatus = "ONLINE";

// T-139: percentage is derived here, not stored server-side - `total`/`blocked`
// are already the source of truth (`admin::compute_stats`), a third persisted
// field would just be able to drift from them. `total === 0` (log window empty,
// e.g. right after a restart) must render as "no data" rather than a NaN/0%
// that would misleadingly claim zero blocking is happening. A rounded 0%/100%
// has the same falseness one level down: a real DNS filter's steady-state
// block rate over a full log window is often well under 1% (most queries
// aren't blocked), so plain Math.round would silently read "0% blocked" while
// blocking is actively happening - and the mirror case (a handful of allowed
// queries rounding away to "100% blocked") is the same lie in the other
// direction. Both edges are called out explicitly instead of rounded through.
function blockedPercentLabel(stats) {
  if (stats.total === 0) {
    return "—";
  }
  const pct = (stats.blocked / stats.total) * 100;
  if (stats.blocked > 0 && pct < 1) {
    return "<1%";
  }
  if (stats.blocked < stats.total && pct > 99) {
    return ">99%";
  }
  return `${Math.round(pct)}%`;
}

// T-176: the timeout-mode radios + baseline-fallback checkbox. Moved out of
// #app-body into its own card inside the advanced disclosure.
//
// The heading (with its "?" field-help <details>) is built once by
// buildTimeoutConfigHeading() below, called only from renderTranslatedCards()
// - NOT here. Bug found in live smoke-testing (2026-09-22): this function
// used to rebuild the whole card's innerHTML, heading included, on every 2s
// status-poll tick; a user-opened field-help <details> got silently replaced
// by a fresh closed one within ~2s, looking like it "closed itself." Every
// other card's field-help survives because its whole card is only ever
// rebuilt from renderTranslatedCards() (locale change / bootstrap), never the
// 2s poll - this card is the one exception that also needs live status
// (timeout_mode / serve_baseline_when_filters_unreachable), so only the
// fields subtree below is poll-driven, same split as the heading/fields
// separation this fixes it into.
// Found in live smoke-testing (2026-09-22): the radio labels used to render
// the bare config-file identifier (`fail_open`/`fail_closed`/`degraded`) as
// the *entire* visible label - correct per GLOSSARY.md ("these identifiers
// stay untranslated, quoted inside a sentence"), but there was no sentence
// here, just the naked lowercase literal. The identifier still stays
// untranslated per that same rule (kept in parens); this only adds the
// translated word describing what it does.
const TIMEOUT_MODE_LABEL_KEYS = {
  fail_open: "timeoutConfig.mode.failOpen",
  fail_closed: "timeoutConfig.mode.failClosed",
  degraded: "timeoutConfig.mode.degraded",
};

function renderTimeoutConfig(status) {
  const fields = document.getElementById("timeout-config-fields");
  if (!fields) {
    return; // heading/fields not built yet (dictionary still loading)
  }
  const configWarning =
    configPersistFailed || status.persisted === false
      ? `<div class="notice warn">${t("warning.notPersisted")}</div>`
      : "";
  const applyError = configApplyError ? configApplyError() : "";
  // T-249: rebuild only when what the inputs show changed - an unchanged 2s
  // poll must not replace (and re-focus, scrolling back to) the control the
  // user is on. A locale switch builds a fresh `fields`, so it still renders.
  const signature = [
    status.timeout_mode,
    status.serve_baseline_when_filters_unreachable,
    configWarning !== "",
    applyError,
    CURRENT_LOCALE,
  ].join("|");
  // ...and only while the DOM still shows the server's state: a radio clicked
  // whose POST failed without changing the server must still be reverted.
  const checkedMode = fields.querySelector('input[name="timeout-mode"]:checked');
  const baselineToggle = fields.querySelector("#baseline-fallback-toggle");
  const domMatchesServer =
    checkedMode !== null &&
    checkedMode.value === status.timeout_mode &&
    baselineToggle !== null &&
    baselineToggle.checked === Boolean(status.serve_baseline_when_filters_unreachable);
  if (fields.dataset.rendered === signature && domMatchesServer) {
    return;
  }
  fields.dataset.rendered = signature;
  // A real change still rebuilds: put keyboard focus back on the same control
  // instead of dropping it to <body>.
  const focused = fields.contains(document.activeElement) ? document.activeElement : null;
  const refocus =
    focused &&
    (focused.id ? `#${focused.id}` : `input[name="${focused.name}"][value="${focused.value}"]`);
  fields.innerHTML = `
    ${configWarning}
    <div class="radio-group">
      ${["fail_open", "fail_closed", "degraded"]
        .map(
          (mode) => `
        <label class="radio-opt">
          <input type="radio" name="timeout-mode" value="${mode}" ${status.timeout_mode === mode ? "checked" : ""} />
          <span>${t(TIMEOUT_MODE_LABEL_KEYS[mode])}</span>
        </label>`
        )
        .join("")}
    </div>
    <label class="radio-opt baseline-fallback-opt">
      <input type="checkbox" id="baseline-fallback-toggle" ${status.serve_baseline_when_filters_unreachable ? "checked" : ""} />
      <span>${t("timeoutConfig.baselineFallbackLabel")}</span>
    </label>
  `;
  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  errorLine.textContent = applyError;
  fields.appendChild(errorLine);
  document
    .querySelectorAll('input[name="timeout-mode"]')
    .forEach((el) => el.addEventListener("change", onConfigChanged));
  const baselineFallback = document.getElementById("baseline-fallback-toggle");
  if (baselineFallback) {
    baselineFallback.addEventListener("change", onConfigChanged);
  }
  const refocusTarget = refocus ? fields.querySelector(refocus) : null;
  if (refocusTarget) {
    refocusTarget.focus({ preventScroll: true });
  }
}

// Built once per translation pass (renderTranslatedCards()), never by the 2s
// poll - see renderTimeoutConfig()'s own comment for why the split exists.
function buildTimeoutConfigHeading() {
  timeoutConfigBody.textContent = "";
  timeoutConfigBody.appendChild(cardHeading(t("timeoutConfig.heading"), "timeoutMode"));
  const fields = document.createElement("div");
  fields.id = "timeout-config-fields";
  timeoutConfigBody.appendChild(fields);
}

// T-324: the server's network card. `listening_on` entries are
// `192.168.1.10:53` / `[fd00::1]:53`; the host keeps its brackets for URLs.
function lanHost(socketAddress) {
  return socketAddress.replace(/:\d+$/, "");
}

function lanCodeList(values) {
  const list = document.createElement("ul");
  list.className = "lan-values";
  values.forEach((value) => {
    const item = document.createElement("li");
    const code = document.createElement("code");
    code.dir = "ltr";
    code.translate = false;
    code.textContent = value;
    item.appendChild(code);
    list.appendChild(item);
  });
  return list;
}

function lanParagraph(key, params, className) {
  const p = document.createElement("p");
  if (className) {
    p.className = className;
  }
  p.textContent = t(key, params);
  return p;
}

function renderLan(status) {
  const fields = document.getElementById("lan-fields");
  if (!fields || !serverEdition()) {
    return;
  }
  const lan = (status.plain_dns && status.plain_dns.lan) || null;
  const signature = JSON.stringify([lan, CURRENT_LOCALE]);
  if (fields.dataset.rendered === signature) {
    return;
  }
  fields.dataset.rendered = signature;
  fields.textContent = "";
  if (!lan || (lan.listening_on || []).length === 0) {
    fields.appendChild(lanParagraph("lan.none"));
    return;
  }
  const hosts = lan.listening_on.map(lanHost);
  fields.appendChild(lanParagraph("lan.addresses"));
  fields.appendChild(lanCodeList(hosts.map((host) => host.replace(/^\[|\]$/g, ""))));
  fields.appendChild(lanParagraph("lan.routerHint"));
  fields.appendChild(lanParagraph("lan.allowFrom"));
  fields.appendChild(lanCodeList(lan.allow_from || []));
  if (typeof lan.doh_port === "number") {
    fields.appendChild(lanParagraph("lan.doh"));
    fields.appendChild(lanCodeList(hosts.map((host) => `https://${host}:${lan.doh_port}/dns-query`)));
  }
  if (typeof lan.dot_port === "number") {
    fields.appendChild(lanParagraph("lan.dot"));
    fields.appendChild(lanCodeList(hosts.map((host) => `${host}:${lan.dot_port}`)));
  }
  if (lan.lan_cert_sha256) {
    const expires =
      typeof lan.lan_cert_expires_unix === "number"
        ? new Date(lan.lan_cert_expires_unix * 1000).toLocaleDateString(CURRENT_LOCALE)
        : "?";
    fields.appendChild(lanParagraph("lan.certTemplate", { expires }));
    fields.appendChild(lanCodeList([lan.lan_cert_sha256]));
  }
  fields.appendChild(
    lanParagraph(
      "lan.countersTemplate",
      { ignored: lan.acl_dropped || 0, limited: lan.rate_limited || 0, dropped: lan.udp_dropped || 0 },
      "rf-desc",
    ),
  );
  fields.appendChild(lanParagraph("lan.configHint", undefined, "rf-desc"));
}

// T-305 batch 3c: the plain-DNS (port 53) card. Status-driven like the
// timeout card; the open confirm and an in-flight POST hold the rebuild off.
const plainDnsBody = document.getElementById("plain-dns-body");
let plainDnsConfirmOpen = false;
let plainDnsBusy = false;
let plainDnsError = null;
let plainDnsNotSaved = false;

const PLAIN_DNS_BIND_FAILURE_KEYS = {
  PORT_IN_USE: "plainDns.bindFailed.portInUse",
  PERMISSION_DENIED: "plainDns.bindFailed.permissionDenied",
  OTHER: "plainDns.bindFailed.other",
};

// The last status said port 53 is on: programs the user pointed at
// 127.0.0.1 are without DNS while the service is down or consent is off.
function plainDnsOn() {
  return Boolean(lastStatus && lastStatus.plain_dns && lastStatus.plain_dns.enabled);
}

async function postPlainDns(enabled) {
  const response = await adminFetch("/admin/plain-dns", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function setPlainDns(enabled) {
  plainDnsBusy = true;
  try {
    const status = await postPlainDns(enabled);
    plainDnsNotSaved = status.persisted === false;
    plainDnsError = null;
    plainDnsBusy = false;
    render(status);
  } catch (err) {
    plainDnsError = t("plainDns.changeFailedTemplate", { message: errorMessage(err) });
    plainDnsBusy = false;
    if (lastStatus) {
      renderPlainDns(lastStatus);
    }
  }
  focusIfPresent(document.querySelector("#plain-dns-fields button"));
}

function plainDnsParagraph(key, params, className) {
  const p = document.createElement("p");
  if (className) {
    p.className = className;
  }
  p.textContent = tEdition(key, params);
  return p;
}

function plainDnsButton(id, key, onClick, className) {
  const button = document.createElement("button");
  button.type = "button";
  button.id = id;
  if (className) {
    button.className = className;
  }
  button.textContent = t(key);
  button.addEventListener("click", () => {
    button.disabled = true;
    onClick(button);
  });
  return button;
}

function buildPlainDnsConfirm(fields, enableButton) {
  const confirm = document.createElement("div");
  confirm.hidden = true;
  const notice = document.createElement("div");
  notice.className = "notice warn";
  notice.appendChild(plainDnsParagraph("plainDns.confirm.intro"));
  const list = document.createElement("ul");
  [
    "plainDns.confirm.noOsChange",
    "plainDns.confirm.stopMeansNoDns",
    // A hotel Wi-Fi sign-in page is a laptop's problem, not a server's.
    ...(serverEdition() ? [] : ["plainDns.confirm.captivePortal"]),
    "plainDns.confirm.allPrograms",
    "plainDns.confirm.noFallbackDns",
    "plainDns.confirm.localNames",
  ].forEach((key) => {
    const item = document.createElement("li");
    item.textContent = tEdition(key);
    list.appendChild(item);
  });
  notice.appendChild(list);
  confirm.appendChild(notice);
  const row = document.createElement("div");
  row.className = "rf-confirm-row";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = t("common.cancel");
  const go = document.createElement("button");
  go.type = "button";
  go.className = "rf-confirm";
  go.id = "plain-dns-confirm";
  go.textContent = t("plainDns.confirmButton");
  row.appendChild(cancel);
  row.appendChild(go);
  confirm.appendChild(row);
  fields.appendChild(confirm);

  const close = (refocus) => {
    confirm.hidden = true;
    plainDnsConfirmOpen = false;
    enableButton.disabled = false;
    if (refocus) {
      focusIfPresent(enableButton);
    }
  };
  enableButton.addEventListener("click", () => {
    confirm.hidden = false;
    plainDnsConfirmOpen = true;
    announceConfirm(notice);
  });
  cancel.addEventListener("click", () => close(true));
  confirm.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      close(true);
    }
  });
  confirm.addEventListener("focusout", (event) => {
    if (!document.hasFocus()) {
      return; // another window took focus; the confirm stays where it was
    }
    if (!confirm.hidden && !confirm.contains(event.relatedTarget)) {
      close(false);
    }
  });
  go.addEventListener("click", () => {
    go.disabled = true;
    confirm.hidden = true;
    plainDnsConfirmOpen = false;
    setPlainDns(true);
  });
}

function renderPlainDns(status) {
  const fields = document.getElementById("plain-dns-fields");
  if (!fields || plainDnsConfirmOpen || plainDnsBusy) {
    return;
  }
  const view = status.plain_dns;
  plainDnsBody.hidden = !view; // a service older than the card
  if (!view) {
    return;
  }
  const signature = [
    view.enabled,
    view.state,
    view.bind_failure || "",
    (view.listening_on || []).join(","),
    view.udp_dropped || 0,
    plainDnsNotSaved,
    plainDnsError || "",
    CURRENT_LOCALE,
  ].join("|");
  if (fields.dataset.rendered === signature) {
    return;
  }
  fields.dataset.rendered = signature;
  fields.textContent = "";
  if (plainDnsNotSaved) {
    const warn = document.createElement("div");
    warn.className = "notice warn";
    warn.textContent = t("warning.notPersisted");
    fields.appendChild(warn);
  }
  if (view.state === "LISTENING") {
    fields.appendChild(
      plainDnsParagraph("plainDns.listeningTemplate", {
        addresses: (view.listening_on || []).join(", "),
      }),
    );
    fields.appendChild(plainDnsParagraph("plainDns.stepsIntro"));
    const steps = document.createElement("ol");
    ["plainDns.step1", "plainDns.step2", "plainDns.step3"].forEach((key) => {
      const item = document.createElement("li");
      item.textContent = tEdition(key);
      steps.appendChild(item);
    });
    fields.appendChild(steps);
    fields.appendChild(plainDnsParagraph("plainDns.undoHint", undefined, "rf-desc"));
    if (view.udp_dropped > 0) {
      fields.appendChild(
        plainDnsParagraph("plainDns.udpDroppedTemplate", { count: view.udp_dropped }, "rf-desc"),
      );
    }
    fields.appendChild(plainDnsButton("plain-dns-disable", "plainDns.disableButton", () => setPlainDns(false)));
  } else if (view.state === "BIND_FAILED") {
    const warn = document.createElement("div");
    warn.className = "notice warn";
    warn.textContent = t(PLAIN_DNS_BIND_FAILURE_KEYS[view.bind_failure] || "plainDns.bindFailed.other");
    fields.appendChild(warn);
    fields.appendChild(plainDnsParagraph("plainDns.bindFailedHint", undefined, "rf-desc"));
    fields.appendChild(plainDnsButton("plain-dns-retry", "plainDns.retryButton", () => setPlainDns(true)));
    fields.appendChild(document.createTextNode(" "));
    fields.appendChild(plainDnsButton("plain-dns-disable", "plainDns.disableButton", () => setPlainDns(false)));
  } else {
    fields.appendChild(plainDnsParagraph("plainDns.offDescription"));
    const enable = document.createElement("button");
    enable.type = "button";
    enable.id = "plain-dns-enable";
    enable.textContent = t("plainDns.enableButton");
    fields.appendChild(enable);
    buildPlainDnsConfirm(fields, enable);
  }
  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  errorLine.textContent = plainDnsError || "";
  fields.appendChild(errorLine);
}

// Built once per translation pass, like buildTimeoutConfigHeading().
function buildPlainDnsHeading() {
  plainDnsConfirmOpen = false;
  plainDnsBody.textContent = "";
  plainDnsBody.appendChild(cardHeading(tEdition("plainDns.heading"), "plainDns"));
  const fields = document.createElement("div");
  fields.id = "plain-dns-fields";
  plainDnsBody.appendChild(fields);
}

function rebuildPlainDnsCard() {
  renderInBackground(plainDnsBody, buildPlainDnsHeading, () => {
    rebuildPlainDnsCard();
    refresh();
  });
}

// T-241 follow-up: `status.app_version` is `AdminStatusResponse.app_version`
// (`dnsqb-service`'s own `CARGO_PKG_VERSION`) - so a screenshot of this page
// is self-identifying the same way the tray's dialog titles already are.
// `#[serde(default)]` on the server means a pre-T-241 service decodes as
// `""` here too; omit the suffix rather than show a fabricated version.
function renderAppTitle(version) {
  appTitle.textContent = version ? `DNS Quorum Filter ${version}` : "DNS Quorum Filter";
}

function render(status) {
  lastStatus = status;
  renderAppTitle(status.app_version);
  // `|| "ONLINE"` makes the fail-open default provable from this line alone
  // (not just true by the server's own NetworkStatusView::#[default] Online)
  // - an older/malformed response missing `network` must not read as offline
  // and lock out the two guarded controls below.
  lastNetworkStatus = status.network || "ONLINE";
  renderProtectionHero(heroPresentation(status.hero_state, status.stats));
  const certMissing = status.hero_state === "CERT_NOT_TRUSTED";
  if (certMissing !== heroCertMissing) {
    heroCertMissing = certMissing;
    syncBrowserSetupFold();
  }
  const consentPending = status.hero_state === "CONSENT_REQUIRED";
  filterControlsBody.classList.toggle("is-pending-consent", consentPending);
  document.getElementById("filter-consent-pending").hidden = !consentPending;
  renderLastQuery(browserLastQuery(status));
  renderStartupTask(status.startup_task);
  applyEdition();
  // T-128: the always-visible rating-filter «bubble» badge. On the 2s poll
  // path (unlike the #rating-filter-body card) so it can't go stale; a
  // no-op empty div whenever the bubble is off, which is the common case.
  renderRatingFilterBadge(status.rating_filter);
  renderTimeoutConfig(status);
  renderPlainDns(status);
  renderLan(status);
  renderLogRetention(status);
  renderConsentControl(status);
  syncDohUrl(status);
  // T-96: passive indicator that the query log (i.e. browsing history) is
  // being written to disk. T-291: it is switched on in the log card behind a
  // per-event confirm; this line only keeps the standing fact visible.
  const persistWarning = status.encrypted_persistence.query_log
    ? `<div class="notice warn">${t("app.queryLogPersistWarning")}</div>`
    : "";
  // T-97: the same kind of passive, hand-edit-only indicator for the
  // quorum-verdict cache. Independent flag, its own file, its own line.
  const cachePersistWarning = status.encrypted_persistence.cache
    ? `<div class="notice warn">${t("app.cachePersistWarning")}</div>`
    : "";
  // T-138 (Батч 4.5): same passive, hand-edit-only indicator for the
  // personal learned rating-filter zone — a higher privacy tier than
  // either of the two above (it learns which sites *you specifically*
  // visit often/regularly), so it gets the same always-visible treatment,
  // not buried inside the collapsed #rating-filter-body card.
  const personalZoneWarning = status.rating_filter.personal_zone_enabled
    ? `<div class="notice warn">${t("app.personalZonePersistWarning")}</div>`
    : "";
  const appBodyHtml = `
    ${persistWarning}
    ${cachePersistWarning}
    ${personalZoneWarning}
    <div class="card">
      <h2>${t("app.statsHeading")}</h2>
      <div class="stat-row">
        <div>
          <button type="button" class="stat stat-link" data-log-filter="BLOCKED" aria-label="${escapeAttr(t("app.statBlockedShow", { count: status.stats.blocked }))}">${status.stats.blocked}</button>
          <div class="stat-sub">${t("app.statBlocked")}</div>
        </div>
        <div>
          <div class="stat">${status.stats.total}</div>
          <div class="stat-sub">${t("app.statTotal")}</div>
        </div>
        <div>
          <div class="stat">${blockedPercentLabel(status.stats)}</div>
          <div class="stat-sub">${t("app.statBlockedPercent")}</div>
        </div>
      </div>
    </div>
  `;
  // T-277: an unchanged poll leaves the stats card alone, so a number being
  // selected for copying is not wiped every 2 s.
  if (appBody.dataset.rendered !== appBodyHtml) {
    keepFocus(() => {
      appBody.innerHTML = appBodyHtml;
    });
    appBody.dataset.rendered = appBodyHtml;
  }
}

// A translated string going into an attribute of the stats card's HTML.
function escapeAttr(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function renderError(err) {
  // The /admin/status fetch failed - the one hero state the server can't
  // report about itself (T-204). Route through heroPresentation() (not the
  // bare HERO_PRESENTATION.SERVICE_UNREACHABLE object) so state/detail are
  // actually populated - that object only carries `cls`/`action` since
  // Батч 5.2 moved the text into i18n. Batch 5.4 fix: the bare-object call
  // shipped with Батч 5.2 rendered a blank hero headline/detail on a fetch
  // failure.
  renderProtectionHero(heroPresentation("SERVICE_UNREACHABLE"));
  renderLastQuery(undefined);
  renderStartupTask("UNKNOWN");
  // T-321: no consent note without the hero's allow button above it.
  filterControlsBody.classList.remove("is-pending-consent");
  document.getElementById("filter-consent-pending").hidden = true;
  appBody.textContent = "";
  delete appBody.dataset.rendered;
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  appBody.appendChild(panel);
}

// T-250: a failed POST is this card's own error, not the service being down -
// renderError() would put SERVICE_UNREACHABLE in the hero (wrong on a 400) and
// no status event follows a failed POST to put the radio back.
async function onConfigChanged() {
  try {
    const status = await applyCurrentConfig();
    configPersistFailed = status.persisted === false;
    configApplyError = null;
    render(status);
  } catch (err) {
    const message = errorMessage(err);
    configApplyError = () => t("timeoutConfig.applyFailedTemplate", { message });
    if (lastStatus) {
      renderTimeoutConfig(lastStatus);
    }
  }
}

async function refresh() {
  try {
    render(await getStatus());
  } catch (err) {
    renderError(err);
  }
}

// T-277: GET /admin/events pushes "topic X changed" (and the status JSON
// itself) instead of a 2 s timer re-fetching everything; each topic re-fetches
// only its own card, through the BACKGROUND path (see paint()). The stream
// sends a `ping` every 10 s, so silence for EVENT_SILENCE_MS - or a dropped
// connection - means the service is gone: the hero says so at once (the
// SERVICE_UNREACHABLE a failed poll used to produce) and the old poll takes
// over until a reconnect succeeds. A non-200 answer (503: too many open
// tabs) closes the stream without saying the service is down - the poll's
// first answer shows the real state.
const EVENT_SILENCE_MS = 25000;
const POLL_INTERVAL_MS = 2000;
const RECONNECT_MIN_MS = 5000;
const RECONNECT_MAX_MS = 60000;
const LOG_PUSH_THROTTLE_MS = 1000;
const TOPIC_REFRESH = {
  overrides: () => refreshOverrides(BACKGROUND),
  providers: () => refreshProviders(BACKGROUND),
  "cache-config": () => refreshCacheConfig(BACKGROUND),
  geoip: () => refreshGeoip(BACKGROUND),
  maxmind: () => refreshMaxmind(BACKGROUND),
  cctld: () => refreshCctldBlock(BACKGROUND),
  "rating-filter": () => refreshRatingFilter(BACKGROUND),
  "blocklist-bundles": () => refreshBlocklistBundles(BACKGROUND),
  jobs: () => refreshJobs(BACKGROUND),
  log: scheduleLogRefresh,
};
let eventSource = null;
let pushLive = false;
let pushEverOpened = false;
let pollTimer = null;
let silenceTimer = null;
let reconnectTimer = null;
let reconnectDelay = RECONNECT_MIN_MS;
let logRefreshTimer = null;

function startPolling() {
  if (pollTimer === null) {
    refresh();
    pollTimer = setInterval(refresh, POLL_INTERVAL_MS);
  }
}

function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function setPushLive(live) {
  pushLive = live;
  renderLogLiveMarker();
}

function armSilenceWatchdog() {
  clearTimeout(silenceTimer);
  silenceTimer = setTimeout(() => pushLost(true), EVENT_SILENCE_MS);
}

function pushLost(unreachable) {
  clearTimeout(silenceTimer);
  if (eventSource !== null) {
    eventSource.close();
    eventSource = null;
  }
  setPushLive(false);
  if (unreachable) {
    renderProtectionHero(heroPresentation("SERVICE_UNREACHABLE"));
    renderLastQuery(undefined);
    renderStartupTask("UNKNOWN");
  }
  startPolling();
  if (reconnectTimer === null) {
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectEvents();
    }, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 2, RECONNECT_MAX_MS);
  }
}

function reopenEventStream() {
  clearTimeout(silenceTimer);
  clearTimeout(reconnectTimer);
  reconnectTimer = null;
  reconnectDelay = RECONNECT_MIN_MS;
  if (eventSource !== null) {
    eventSource.close();
  }
  connectEvents();
}

// Throttled, not per entry: while browsing, entries arrive many times a second.
function scheduleLogRefresh() {
  if (logReaderAway()) {
    logUpdateMissed = true;
    renderLogLiveMarker();
    return;
  }
  if (logRefreshTimer !== null) {
    return;
  }
  logRefreshTimer = setTimeout(() => {
    logRefreshTimer = null;
    if (logReaderAway()) {
      logUpdateMissed = true;
    } else {
      refreshLog(BACKGROUND);
    }
  }, LOG_PUSH_THROTTLE_MS);
}

function connectEvents() {
  const source = openEventStream("/admin/events");
  eventSource = source;
  const live = (handler) => (event) => {
    if (eventSource !== source) {
      return; // a stream already given up on
    }
    armSilenceWatchdog();
    handler(event);
  };
  source.addEventListener(
    "open",
    live(() => {
      stopPolling();
      reconnectDelay = RECONNECT_MIN_MS;
      setPushLive(true);
      // Changes made while disconnected sent no event: catch every card up.
      if (pushEverOpened) {
        Object.values(TOPIC_REFRESH).forEach((refreshTopic) => refreshTopic());
      }
      pushEverOpened = true;
    })
  );
  source.addEventListener(
    "status",
    live((event) => {
      try {
        render(JSON.parse(event.data));
      } catch (err) {
        renderError(err);
      }
    })
  );
  Object.entries(TOPIC_REFRESH).forEach(([topic, refreshTopic]) =>
    source.addEventListener(topic, live(refreshTopic))
  );
  source.addEventListener("ping", live(() => {}));
  source.addEventListener("error", () => {
    if (eventSource === source) {
      pushLost(source.readyState !== 2);
    }
  });
  armSilenceWatchdog();
}

function startLiveUpdates() {
  if (currentSession !== null || typeof EventSource === "function") {
    connectEvents();
  } else {
    startPolling();
  }
}

// T-151 Батч 5.2: wait for DICTIONARY_READY first - every card in
// renderTranslatedCards() calls t()/tPlural(), so the first paint must not
// race the dictionary fetch. This is now the single top-level kickoff for
// all of them (the standalone refreshOverrides()/refreshCacheConfig()/
// refreshProviders()/buildLogFilterRow() calls further down were folded in
// here - grep for "renderTranslatedCards()" if one of those cards looks
// like it isn't loading on its own any more, it's on purpose). The <select>
// listener is attached exactly once here, never inside a render function
// (see the comment on #locale-switcher in index.html).
(async () => {
  await DICTIONARY_READY;
  applyDocumentLanguage();
  populateLocaleSelect();
  localeSelect.addEventListener("change", (event) => setLocale(event.target.value));
  [
    timeoutConfigBody, plainDnsBody, overridesBody, cacheConfigBody, geoipBody, geoipMaxmindBody,
    logBody, providersBody, ratingFilterBody, blocklistBundlesBody, cctldBlockBody, jobsBody,
  ].forEach(watchCard);
  renderTranslatedCards();
  renderSessionControls();
  applyEdition();
  // T-204: cert-trust used to be its own GET here (+ a visibilitychange
  // re-fetch). It is now a field of `status.hero_state`, computed server-side
  // from a cache the background `cert_watch` poll keeps warm (T-211), so the
  // 2s poll below picks up a tray-side "Видалити сертифікат" on its own.
  // `in_flight` (a live count of requests being resolved right now) is
  // otherwise only ever sampled at the instant of a toggle click - a page
  // that only re-renders on user action would show it near-permanently 0,
  // reading as "the resolver is idle" even while it's busy (the same
  // honesty failure this project already corrected twice: T-66's cold/warm
  // relabel, T-52's "never a fake 0/0 stat"). T-277: the server now pushes
  // every status change (startLiveUpdates()); the 2 s poll remains only as
  // the fallback when the push stream is unavailable.
  startLiveUpdates();
})();

// T-47: the override-list editor. Deliberately NOT part of refresh()/render()
// above and NOT on the 2s poll - #overrides-body is a separate DOM subtree
// from #app-body specifically so a free-text "add domain" input in progress
// never gets wiped by an unrelated timer tick (index.html's own comment on
// the container explains this). Fetches once on load, and again after every
// add/remove action - not on a timer, since nothing else changes this list.

async function getOverrides() {
  const response = await adminFetch("/admin/overrides");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function addOverride(pattern, list) {
  const response = await adminFetch("/admin/overrides/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pattern, list }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function removeOverride(domain, isWildcard, list) {
  const response = await adminFetch("/admin/overrides/remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, is_wildcard: isWildcard, list }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// Built via DOM methods (createElement/textContent), not the string-
// interpolated innerHTML pattern render() uses above - admin_ui.rs's own
// module doc comment flags exactly this gap for a future screen that
// renders a domain into innerHTML (this page's CSP doesn't set Trusted
// Types, so string interpolation here would need manual escaping instead
// of construction-time safety). This is that screen.
function overrideListItem(entry, list, conflicts) {
  const li = document.createElement("li");
  li.className = "override-item";
  const label = document.createElement("span");
  label.textContent = entry.is_wildcard ? `*.${entry.domain}` : entry.domain;
  li.appendChild(label);
  if (conflicts.includes(entry.domain)) {
    li.classList.add("conflict");
    const note = document.createElement("span");
    note.className = "conflict-note";
    // SPEC.md §5: allowlist wins on conflict - the UI must show this, not
    // silently apply it. Shown on both the allowlist and blocklist entry
    // for the same domain, not just one side.
    note.textContent = t("overrides.conflictNote");
    li.appendChild(note);
  }
  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "override-remove";
  removeBtn.textContent = t("common.delete");
  removeBtn.addEventListener("click", async () => {
    try {
      await removeOverride(entry.domain, entry.is_wildcard, list);
      await refreshOverrides();
      // T-224: without this, a log-row "В allowlist"/"В blocklist" button
      // that was disabled+"✓ Додано" for this exact domain stays stuck that
      // way after the override is removed here - refreshLog() rebuilds
      // #log-results (safe per its own comment below), giving that row a
      // fresh, re-clickable button. Same trade-off the log-row add handler
      // above already accepts for refreshOverrides(): this applies whatever
      // filter is currently sitting in #log-search/#log-decision/#log-voter,
      // even if the user hasn't pressed "Пошук" yet.
      await refreshLog();
    } catch (err) {
      renderOverridesError(err);
    }
  });
  li.appendChild(removeBtn);
  return li;
}

function renderOverrides(data) {
  overridesBody.textContent = "";

  overridesBody.appendChild(cardHeading(t("overrides.heading"), "overrides"));

  // T-47, advisor-caught: an add/remove that live-applies but fails to
  // persist must be visible, not just silently reflected in the response -
  // otherwise a restart could silently drop a filtering rule the user
  // thinks they already saved (the same failure class AdminStatusResponse's
  // own `persisted` field exists to prevent for resolver_config.toml).
  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    overridesBody.appendChild(notPersisted);
  }

  const addRow = document.createElement("div");
  addRow.className = "override-add-row";
  const input = document.createElement("input");
  input.type = "text";
  input.name = "override-pattern";
  input.placeholder = t("overrides.inputPlaceholder");
  const select = document.createElement("select");
  select.name = "override-list";
  const allowOpt = document.createElement("option");
  allowOpt.value = "allowlist";
  allowOpt.textContent = t("overrides.allowOption");
  const blockOpt = document.createElement("option");
  blockOpt.value = "blocklist";
  blockOpt.textContent = t("overrides.blockOption");
  select.appendChild(allowOpt);
  select.appendChild(blockOpt);
  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.textContent = t("overrides.addButton");
  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");

  async function submitAdd() {
    const pattern = input.value.trim();
    if (!pattern) {
      return;
    }
    try {
      errorLine.textContent = "";
      await addOverride(pattern, select.value);
      await refreshOverrides();
    } catch (err) {
      errorLine.textContent = t("overrides.addFailedTemplate", {
        pattern,
        message: errorMessage(err),
      });
    }
  }
  addBtn.addEventListener("click", submitAdd);
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      submitAdd();
    }
  });

  addRow.appendChild(fieldLabel(t("overrides.patternLabel"), input));
  addRow.appendChild(fieldLabel(t("overrides.listLabel"), select));
  addRow.appendChild(addBtn);
  overridesBody.appendChild(addRow);
  overridesBody.appendChild(errorLine);

  const allowHeading = document.createElement("h3");
  allowHeading.textContent = t("overrides.allowlistHeading");
  overridesBody.appendChild(allowHeading);
  const allowList = document.createElement("ul");
  allowList.className = "override-list";
  data.allowlist.forEach((entry) =>
    allowList.appendChild(overrideListItem(entry, "allowlist", data.conflicts))
  );
  overridesBody.appendChild(data.allowlist.length > 0 ? allowList : emptyNote("overrides.allowlistEmpty"));

  const blockHeading = document.createElement("h3");
  blockHeading.textContent = t("overrides.blocklistHeading");
  overridesBody.appendChild(blockHeading);
  const blockList = document.createElement("ul");
  blockList.className = "override-list";
  data.blocklist.forEach((entry) =>
    blockList.appendChild(overrideListItem(entry, "blocklist", data.conflicts))
  );
  overridesBody.appendChild(data.blocklist.length > 0 ? blockList : emptyNote("overrides.blocklistEmpty"));
}

// UX-3: an empty list says so, and what would put something in it.
function emptyNote(key) {
  const p = document.createElement("p");
  p.className = "empty-note";
  p.textContent = t(key);
  return p;
}

function renderOverridesError(err) {
  overridesBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("overrides.heading");
  overridesBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  overridesBody.appendChild(panel);
}

async function refreshOverrides(mode) {
  const again = () => refreshOverrides(BACKGROUND);
  try {
    const data = await getOverrides();
    paint(overridesBody, mode, () => renderOverrides(data), again);
  } catch (err) {
    paint(overridesBody, mode, () => renderOverridesError(err), again);
  }
}

// T-151 Батч 5.2: kicked off from renderTranslatedCards() (bootstrap, near
// the top of this file) instead of a bare top-level call here - its
// cardHeading() reads t("fieldHelp.overrides"), so it must not race
// DICTIONARY_READY.

// T-153: cache TTL/capacity editor. Same reasoning as the overrides section
// above - a separate #cache-config-body DOM subtree, not part of
// refresh()/render(), not on the 2s poll, own fetch/render cycle - number
// inputs the user is actively editing must not lose their value to an
// unrelated timer tick.

async function getCacheConfig() {
  const response = await adminFetch("/admin/cache-config");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function applyCacheConfig(update) {
  const response = await adminFetch("/admin/cache-config/apply", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(update),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

const CACHE_CONFIG_FIELDS = [
  { key: "clamp_min_secs", labelKey: "cacheConfig.field.clampMin" },
  { key: "clamp_max_secs", labelKey: "cacheConfig.field.clampMax" },
  { key: "block_verdict_ttl_secs", labelKey: "cacheConfig.field.blockVerdictTtl" },
  { key: "stale_grace_secs", labelKey: "cacheConfig.field.staleGrace" },
  { key: "max_capacity", labelKey: "cacheConfig.field.maxCapacity" },
];

function renderCacheConfig(data) {
  cacheConfigBody.textContent = "";

  cacheConfigBody.appendChild(cardHeading(t("cacheConfig.heading"), "cache"));

  // Same "silent data loss" concern as #overrides-body's own persisted
  // warning (T-47) - a live-applied change that failed to persist must be
  // visible, not just silently reflected in the response.
  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    cacheConfigBody.appendChild(notPersisted);
  }

  // T-153: a config change rebuilds the whole cache (moka has no live
  // setter for max_capacity/its expiry policy - see CONFIGURATION.md's own
  // explanation of why) - shown here so "Застосувати" isn't a surprise.
  const flushNotice = document.createElement("p");
  flushNotice.className = "cache-config-flush-notice";
  flushNotice.textContent = t("cacheConfig.flushNotice");
  cacheConfigBody.appendChild(flushNotice);

  const inputs = {};
  const form = document.createElement("div");
  form.className = "cache-config-form";
  CACHE_CONFIG_FIELDS.forEach(({ key, labelKey }) => {
    const row = document.createElement("label");
    row.className = "cache-config-row";
    const span = document.createElement("span");
    span.textContent = t(labelKey);
    const input = document.createElement("input");
    input.type = "number";
    input.name = key;
    input.min = "0";
    input.step = "1";
    input.value = String(data[key]);
    inputs[key] = input;
    row.appendChild(span);
    row.appendChild(input);
    form.appendChild(row);
  });
  cacheConfigBody.appendChild(form);

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");

  const applyBtn = document.createElement("button");
  applyBtn.type = "button";
  applyBtn.className = "cache-config-apply";
  applyBtn.textContent = t("cacheConfig.applyButton");
  applyBtn.addEventListener("click", async () => {
    const update = {};
    CACHE_CONFIG_FIELDS.forEach(({ key }) => {
      update[key] = Number(inputs[key].value);
    });
    // Client-side mirror of the server's own from_secs() check - belt and
    // suspenders, not a replacement for it (the server still rejects an
    // inverted range independently).
    if (update.clamp_min_secs > update.clamp_max_secs) {
      errorLine.textContent = t("cacheConfig.minMaxError");
      return;
    }
    try {
      errorLine.textContent = "";
      renderCacheConfig(await applyCacheConfig(update));
    } catch (err) {
      errorLine.textContent = t("cacheConfig.applyFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });
  cacheConfigBody.appendChild(applyBtn);
  cacheConfigBody.appendChild(errorLine);
}

function renderCacheConfigError(err) {
  cacheConfigBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("cacheConfig.heading");
  cacheConfigBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  cacheConfigBody.appendChild(panel);
}

async function refreshCacheConfig(mode) {
  const again = () => refreshCacheConfig(BACKGROUND);
  try {
    const data = await getCacheConfig();
    paint(cacheConfigBody, mode, () => renderCacheConfig(data), again);
  } catch (err) {
    paint(cacheConfigBody, mode, () => renderCacheConfigError(err), again);
  }
}

// --- T-230: background tasks (#jobs-body); T-318: some intervals editable ---

async function getJobs() {
  const response = await adminFetch("/admin/jobs");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function setJobInterval(id, secs) {
  const response = await adminFetch("/admin/jobs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id, secs }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function hasDictKey(key) {
  return Object.prototype.hasOwnProperty.call(DICT, key);
}

// Whole days, else whole hours, minutes, seconds; 1 gets its own word
// ("every minute"), the rest a plural template.
function jobEvery(secs) {
  const units = [
    [86400, "days"],
    [3600, "hours"],
    [60, "minutes"],
    [1, "seconds"],
  ];
  const [size, unit] = units.find(([step]) => secs >= step && secs % step === 0) || [1, "seconds"];
  const n = secs / size;
  return n === 1 ? t(`jobs.every.${unit}.single`) : tPlural(`jobs.every.${unit}`, n);
}

function jobScheduleText(schedule) {
  switch (schedule && schedule.kind) {
    case "EVERY":
      return jobEvery(schedule.secs);
    case "ADAPTIVE":
      return t("jobs.adaptive", {
        idle: jobEvery(schedule.idle_secs),
        recheck: jobEvery(schedule.recheck_secs),
      });
    case "ON_DEMAND":
      return t("jobs.onDemand");
    default:
      return null;
  }
}

// A newer service may send an id or schedule this page has no words for:
// it shows as sent, marked untranslatable.
function rawText(text) {
  const span = document.createElement("span");
  span.setAttribute("translate", "no");
  span.textContent = text;
  return span;
}

function jobsHeading() {
  const heading = document.createElement("h2");
  heading.textContent = t("jobs.heading");
  return heading;
}

// The interval a row's select edits: the idle one for the adaptive check.
function jobCurrentSecs(schedule) {
  if (schedule && schedule.kind === "EVERY") {
    return schedule.secs;
  }
  if (schedule && schedule.kind === "ADAPTIVE") {
    return schedule.idle_secs;
  }
  return null;
}

const JOB_HINT_KEY = {
  GEOIP_UPDATER: "jobs.hint.updates",
  TOPN_UPDATER: "jobs.hint.updates",
  BLOCKLIST_UPDATER: "jobs.hint.updates",
  QUERY_LOG_PERSISTER: "jobs.hint.persist",
  CACHE_PERSISTER: "jobs.hint.persist",
  ZONE_REMOVAL_PERSISTER: "jobs.hint.persist",
  PERSONAL_ZONE_TASK: "jobs.hint.persist",
  REACHABILITY_PROBER: "jobs.hint.reachability",
};

let jobsOutcome = null;
let jobsSaving = false;

// A closed select on Windows fires `change` for every arrow-key step, so a
// keyboard change is sent on Enter or when focus leaves; a mouse pick at once.
function jobIntervalSelect(job, current) {
  const range = job.editable;
  const select = document.createElement("select");
  select.id = `job-interval-${job.id}`;
  const values = Array.isArray(range.choices) ? range.choices.slice() : [];
  if (current !== null && !values.includes(current)) {
    values.push(current);
    values.sort((a, b) => a - b);
  }
  for (const secs of values) {
    const option = document.createElement("option");
    option.value = String(secs);
    const label = jobEvery(secs);
    option.textContent = secs === range.default_secs ? t("jobs.defaultChoice", { value: label }) : label;
    option.selected = secs === current;
    select.appendChild(option);
  }
  let viaKeyboard = false;
  const commit = () => {
    const secs = Number(select.value);
    if (jobsSaving || secs === current || !Number.isFinite(secs)) {
      return;
    }
    saveJobInterval(job.id, secs);
  };
  select.addEventListener("pointerdown", () => {
    viaKeyboard = false;
  });
  select.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      // After the browser's own handling: Enter in an open list picks the
      // highlighted option first.
      setTimeout(commit, 0);
    } else {
      viaKeyboard = true;
    }
  });
  select.addEventListener("change", () => {
    if (!viaKeyboard) {
      commit();
    }
  });
  select.addEventListener("blur", commit);
  return select;
}

async function saveJobInterval(id, secs) {
  jobsSaving = true;
  // Disabling the focused select (Tab from one row to the next saves on blur)
  // drops focus to <body>; the fresh render gives it back.
  const active = document.activeElement;
  const focusedId = active && active.tagName === "SELECT" ? active.id : null;
  jobsBody.querySelectorAll("select").forEach((el) => {
    el.disabled = true;
  });
  try {
    const data = await setJobInterval(id, secs);
    jobsOutcome = data.persisted === false ? { notPersisted: true } : null;
    paint(jobsBody, null, () => renderJobs(data), () => refreshJobs(BACKGROUND));
  } catch (err) {
    jobsOutcome = { error: err };
    // A fresh render puts the server's value back in the select.
    await refreshJobs(null);
  } finally {
    jobsSaving = false;
    const lost = !document.activeElement || document.activeElement === document.body;
    const again = focusedId && lost ? document.getElementById(focusedId) : null;
    if (again && !again.disabled) {
      again.focus();
    }
  }
}

function renderJobRow(job) {
  const item = document.createElement("li");
  const nameKey = `jobs.name.${job.id}`;
  const nameNode = hasDictKey(nameKey) ? document.createTextNode(t(nameKey)) : rawText(String(job.id));
  const current = job.editable ? jobCurrentSecs(job.schedule) : null;
  if (job.editable && current !== null) {
    const label = document.createElement("label");
    label.htmlFor = `job-interval-${job.id}`;
    const name = document.createElement("strong");
    name.appendChild(nameNode);
    label.appendChild(name);
    item.appendChild(label);
    item.appendChild(document.createTextNode(" — "));
    item.appendChild(jobIntervalSelect(job, current));
    if (job.schedule.kind === "ADAPTIVE") {
      item.appendChild(
        document.createTextNode(t("jobs.adaptiveRecheck", { recheck: jobEvery(job.schedule.recheck_secs) })),
      );
    }
  } else {
    const name = document.createElement("strong");
    name.appendChild(nameNode);
    item.appendChild(name);
    item.appendChild(document.createTextNode(" — "));
    const schedule = jobScheduleText(job.schedule);
    item.appendChild(schedule === null ? rawText(JSON.stringify(job.schedule)) : document.createTextNode(schedule));
  }
  const noteKey = `jobs.note.${job.id}`;
  if (hasDictKey(noteKey)) {
    item.appendChild(document.createTextNode(` ${t(noteKey)}`));
  }
  const whenKey = `jobs.onlyWhen.${job.only_when}`;
  if (job.only_when && hasDictKey(whenKey)) {
    item.appendChild(document.createTextNode(` ${t(whenKey)}`));
  } else if (job.only_when) {
    item.appendChild(document.createTextNode(" "));
    item.appendChild(rawText(String(job.only_when)));
  }
  return item;
}

function renderJobs(data) {
  jobsBody.textContent = "";
  jobsBody.appendChild(jobsHeading());
  const jobs = Array.isArray(data.jobs) ? data.jobs : [];
  const intro = document.createElement("p");
  intro.className = "card-intro";
  intro.textContent = t("jobs.intro");
  jobsBody.appendChild(intro);
  if (jobsOutcome && jobsOutcome.notPersisted) {
    const warn = document.createElement("div");
    warn.className = "notice warn";
    warn.textContent = t("warning.notPersisted");
    jobsBody.appendChild(warn);
  } else if (jobsOutcome && jobsOutcome.error) {
    const panel = document.createElement("div");
    panel.className = "notice warn";
    panel.setAttribute("role", "alert");
    panel.textContent = t("error.generic", { message: errorMessage(jobsOutcome.error) });
    jobsBody.appendChild(panel);
  }
  const list = document.createElement("ul");
  list.className = "jobs-list";
  for (const job of jobs) {
    list.appendChild(renderJobRow(job));
  }
  jobsBody.appendChild(list);
  const hints = [];
  for (const job of jobs) {
    const key = JOB_HINT_KEY[job.id];
    if (job.editable && key && !hints.includes(key)) {
      hints.push(key);
    }
  }
  if (hints.length > 0) {
    const notes = document.createElement("ul");
    notes.className = "jobs-hints";
    for (const key of hints) {
      const note = document.createElement("li");
      note.textContent = t(key);
      notes.appendChild(note);
    }
    jobsBody.appendChild(notes);
  }
  if (jobs.some((job) => !job.editable)) {
    const fixed = document.createElement("p");
    fixed.className = "empty-note";
    fixed.textContent = t("jobs.fixed");
    jobsBody.appendChild(fixed);
  }
  const others = data.other_processes;
  if (others && Number.isFinite(others.watcher_secs) && Number.isFinite(others.tray_secs)) {
    const note = document.createElement("p");
    note.className = "empty-note";
    note.textContent = t("jobs.otherProcesses", {
      watcher: jobEvery(others.watcher_secs),
      tray: jobEvery(others.tray_secs),
    });
    jobsBody.appendChild(note);
  }
}

function renderJobsError(err) {
  jobsBody.textContent = "";
  jobsBody.appendChild(jobsHeading());
  const panel = document.createElement("div");
  panel.className = "notice warn";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", { message: errorMessage(err) });
  jobsBody.appendChild(panel);
}

async function refreshJobs(mode) {
  const again = () => refreshJobs(BACKGROUND);
  try {
    const data = await getJobs();
    paint(jobsBody, mode, () => renderJobs(data), again);
  } catch (err) {
    paint(jobsBody, mode, () => renderJobsError(err), again);
  }
}

// T-151 Батч 5.2: kicked off from renderTranslatedCards() - see the comment
// by refreshOverrides() above.

// T-226(а)/Батч 5.3: ISO 3166-1 alpha-2 codes for the GeoIP country-add
// datalist below, generated via `pycountry` (canonical iso-codes data, not
// hand-typed - same "script, not manual retyping" rule this project applies
// to any large data block). T-151/Батч 5.3: this used to also carry an
// English display name per code (a static `{code: name}` object) - that
// half is gone now, replaced by `regionLabel()` below, which asks the
// browser's own `Intl.DisplayNames` for a name in whatever locale is
// active, instead of shipping (and never localising) 249 hardcoded English
// strings.
const GEOIP_COUNTRY_CODES = [
  "AF", "AL", "DZ", "AS", "AD", "AO", "AI", "AQ", "AG", "AR", "AM", "AW",
  "AU", "AT", "AZ", "BS", "BH", "BD", "BB", "BY", "BE", "BZ", "BJ", "BM",
  "BT", "BO", "BQ", "BA", "BW", "BV", "BR", "IO", "BN", "BG", "BF", "BI",
  "CV", "KH", "CM", "CA", "KY", "CF", "TD", "CL", "CN", "CX", "CC", "CO",
  "KM", "CG", "CD", "CK", "CR", "HR", "CU", "CW", "CY", "CZ", "CI", "DK",
  "DJ", "DM", "DO", "EC", "EG", "SV", "GQ", "ER", "EE", "SZ", "ET", "FK",
  "FO", "FJ", "FI", "FR", "GF", "PF", "TF", "GA", "GM", "GE", "DE", "GH",
  "GI", "GR", "GL", "GD", "GP", "GU", "GT", "GG", "GN", "GW", "GY", "HT",
  "HM", "VA", "HN", "HK", "HU", "IS", "IN", "ID", "IR", "IQ", "IE", "IM",
  "IL", "IT", "JM", "JP", "JE", "JO", "KZ", "KE", "KI", "KW", "KG", "LA",
  "LV", "LB", "LS", "LR", "LY", "LI", "LT", "LU", "MO", "MG", "MW", "MY",
  "MV", "ML", "MT", "MH", "MQ", "MR", "MU", "YT", "MX", "FM", "MD", "MC",
  "MN", "ME", "MS", "MA", "MZ", "MM", "NA", "NR", "NP", "NL", "NC", "NZ",
  "NI", "NE", "NG", "NU", "NF", "KP", "MK", "MP", "NO", "OM", "PK", "PW",
  "PS", "PA", "PG", "PY", "PE", "PH", "PN", "PL", "PT", "PR", "QA", "RO",
  "RU", "RW", "RE", "BL", "SH", "KN", "LC", "MF", "PM", "VC", "WS", "SM",
  "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SX", "SK", "SI", "SB", "SO",
  "ZA", "GS", "KR", "SS", "ES", "LK", "SD", "SR", "SJ", "SE", "CH", "SY",
  "TW", "TJ", "TZ", "TH", "TL", "TG", "TK", "TO", "TT", "TN", "TM", "TC",
  "TV", "TR", "UG", "UA", "AE", "GB", "US", "UM", "UY", "UZ", "VU", "VE",
  "VN", "VG", "VI", "WF", "EH", "YE", "ZM", "ZW", "AX"
];

// Локалізована назва регіону за ISO/CLDR-кодом (Батч 5.3) - ділиться між
// GeoIP-датаlist'ом і cctldLabel() нижче. Кешується по CURRENT_LOCALE, не
// захоплюється один раз при завантаженні модуля: setLocale() присвоює
// CURRENT_LOCALE до виклику renderTranslatedCards(), тож кеш інвалідується
// сам, без окремого "скинути" кроку. Жодного try/catch - кожен код, що сюди
// доходить, уже або сервер-валідований, або regex-звужений на вході
// (`/^[A-Z]{2}$/`); Intl.DisplayNames кидає RangeError лише на синтаксично
// невалідний субтег (цифри тощо), а для невідомого, але валідного коду тихо
// повертає сам код назад - той самий fallback, що раніше давав `|| code`.
let regionNamesCache = null;
let regionNamesCacheLocale = null;
function regionLabel(code) {
  if (regionNamesCacheLocale !== CURRENT_LOCALE) {
    regionNamesCache = new Intl.DisplayNames([CURRENT_LOCALE], { type: "region" });
    regionNamesCacheLocale = CURRENT_LOCALE;
  }
  return regionNamesCache.of(code.toUpperCase());
}

// Фаза 5, Батч 5.3: ccTLD-block editor (T-118, SPEC.md §5.2). Same isolation
// reasoning as #overrides-body/#geoip-body below - a free-text combobox
// input being typed into must not be wiped by the unrelated 2s status poll,
// so this has its own fetch/render cycle off GET /admin/status (once on
// load) + the POST /admin/cctld-block response, same shape as
// #rating-filter-body. `[cctld_block]` has no `enabled` flag - an empty
// list already means "off" (CctldBlockStatusView's own doc comment), so
// unlike rating-filter there's no on/off switch or arm-on-enable step here.

// SPEC.md §5.2's own bluntness, translated - analogous to
// GEOIP_OVER_BLOCKING_WARNING below but about a different risk: a ccTLD
// match blocks by domain suffix alone, catching every legitimate site
// registered under that TLD regardless of who actually runs it or where its
// content is hosted (a `.io`/`.co`-registered business with nothing to do
// with the sponsoring territory, for instance) - not a GeoIP-style anycast
// routing quirk, but the same class of "the signal is real but coarse"
// warning T-118 asked for alongside the picker itself.
function cctldOverBlockingWarning() {
  return t("cctldBlock.overBlockingWarning");
}

// ccTLD codes that aren't ISO 3166-1 alpha-2 (so aren't in
// GEOIP_COUNTRY_CODES) but are real, delegated ccTLDs - the three TASKS.md
// itself named as the reconciliation to do before reusing GeoIP's code set:
// `.uk` (the UK's actual ccTLD - its ISO code is GB, there is no `.gb`),
// `.eu` (European Union, a valid CLDR region despite not being a country),
// `.su` (the Soviet Union's ccTLD - still delegated and in use today, a
// genuinely separate namespace from `.ru`, not a historical alias of it).
// `.tp` (East Timor's old ccTLD, superseded by `.tl`, already in
// GEOIP_COUNTRY_CODES) is deliberately left out of this suggestion
// catalogue - IANA retired it, no live reason to suggest blocking it. This
// catalogue is discoverability only, same as GEOIP_COUNTRY_CODES's datalist
// - `validate_cctld_code` accepts any syntactically valid 2-letter code,
// and the combobox below has its own typed-code fallback for anything not
// listed here (so a code missing from this catalogue is a worse search
// experience, never a capability gap).
// Lowercased, unlike GEOIP_COUNTRY_CODES itself (which stays uppercase for
// the GeoIP card's own display convention) - a ccTLD suffix is
// conventionally written lowercase (`.ru`, not `.RU`), and the server
// always echoes `blocked_codes` lowercase (`validate_cctld_code`), so
// showing `RU` here would be a visible, un-caught-by-any-test inconsistency
// against the three hand-typed additions below, which were already
// lowercase (caught live in Chrome under a Japanese locale, not by a test -
// admin_ui.rs only asserts substrings, never renders the actual menu).
const CCTLD_CODES = GEOIP_COUNTRY_CODES.map((code) => code.toLowerCase()).concat([
  "uk",
  "eu",
  "su",
]);

// `Intl.DisplayNames`'s own CLDR data maps `SU` to "Russia" (SU is treated
// as a historical alias of RU) - misleading here, where an operator is
// choosing what to block and `.su` is a genuinely separate, still-live
// namespace from `.ru`. One explicit override, not a general exceptions
// map - `uk`/`eu`/`tp` were all checked and already resolve sensibly
// through regionLabel() alone.
//
// Side effect, not a bug: this override text itself contains ".ru", so
// visibleCodes()'s label-substring search surfaces `su` as a match on the
// query "ru" too (confirmed live) - a coincidence of this override's own
// wording, not a code/label mismatch to "fix" later.
function cctldLabel(code) {
  if (code.toLowerCase() === "su") {
    return t("cctldBlock.sovietUnionLabel");
  }
  return regionLabel(code);
}

async function setCctldBlock(blockedCodes) {
  const response = await adminFetch("/admin/cctld-block", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ blocked_codes: blockedCodes }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function renderCctldBlock(status) {
  const cc = status.cctld_block;
  cctldBlockBody.textContent = "";

  const heading = document.createElement("h2");
  heading.textContent = t("cctldBlock.heading");
  cctldBlockBody.appendChild(heading);

  const desc = document.createElement("p");
  desc.className = "rf-desc";
  desc.textContent = t("cctldBlock.description");
  cctldBlockBody.appendChild(desc);

  // Same "silent data loss" concern as #overrides-body/#geoip-body/
  // #rating-filter-body (T-47/T-57/T-77/T-127 - CLAUDE.md's own recurring
  // pattern, "a failed disk save must surface persisted: false"). Not on
  // the 2s poll, so this stays on screen until the next action, same as
  // #rating-filter-body.
  if (status.persisted === false) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    cctldBlockBody.appendChild(notPersisted);
  }

  const card = document.createElement("div");
  card.className = "rf-card";

  // Save-time arm-confirm block, hidden until a save adds at least one new
  // code (Три Б: "an always-on warning ≡ no warning", T-77's own
  // arm-on-add precedent) - a save that only removes codes de-risks and
  // commits immediately below, no arming.
  const confirmNotice = document.createElement("div");
  confirmNotice.className = "notice warn";
  confirmNotice.hidden = true;
  confirmNotice.textContent = cctldOverBlockingWarning();
  card.appendChild(confirmNotice);

  const confirmRow = document.createElement("div");
  confirmRow.className = "rf-confirm-row cc-confirm-row";
  confirmRow.hidden = true;
  confirmRow.dataset.pending = "";
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.textContent = t("common.cancel");
  const confirmBtn = document.createElement("button");
  confirmBtn.type = "button";
  confirmBtn.className = "rf-confirm cc-confirm";
  confirmBtn.textContent = t("cctldBlock.confirmBlockButton");
  confirmRow.appendChild(cancelBtn);
  confirmRow.appendChild(confirmBtn);
  card.appendChild(confirmRow);

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  card.appendChild(errorLine);

  // Same "no local optimistic state" rule as #rating-filter-body - picked
  // codes are re-seeded from the server's own echo on every render.
  const savedCodes = cc.blocked_codes.slice();
  const picked = new Set(savedCodes);

  const combo = document.createElement("div");
  combo.className = "rf-combo cc-combo";
  const input = document.createElement("input");
  input.type = "text";
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", "cc-code-menu");
  input.setAttribute("aria-autocomplete", "list");
  input.name = "cctld-code";
  input.id = "cctld-code-input";
  const inputLabel = document.createElement("label");
  inputLabel.className = "field-label";
  inputLabel.htmlFor = input.id;
  inputLabel.textContent = t("cctldBlock.searchAriaLabel");
  input.placeholder = t("cctldBlock.inputPlaceholder");
  const menu = document.createElement("ul");
  menu.className = "rf-menu cc-menu";
  menu.id = "cc-code-menu";
  menu.setAttribute("role", "listbox");
  menu.setAttribute("aria-multiselectable", "true");
  menu.hidden = true;
  combo.appendChild(input);
  combo.appendChild(menu);
  card.appendChild(inputLabel);
  card.appendChild(combo);

  const pickedList = document.createElement("ul");
  pickedList.className = "rf-picked cc-picked";
  card.appendChild(pickedList);

  const emptyLine = document.createElement("p");
  emptyLine.className = "rf-empty cc-empty";
  emptyLine.textContent = t("cctldBlock.emptyLine");
  card.appendChild(emptyLine);

  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "rf-save cc-save";
  saveBtn.textContent = t("common.save");
  saveBtn.hidden = true;
  saveBtn.dataset.pending = "";
  card.appendChild(saveBtn);

  let activeIndex = -1;

  function pickedMatchesSaved() {
    if (picked.size !== savedCodes.length) {
      return false;
    }
    return savedCodes.every((code) => picked.has(code));
  }

  function syncSaveBtn() {
    saveBtn.hidden = pickedMatchesSaved();
  }

  function hasAdditions() {
    return [...picked].some((code) => !savedCodes.includes(code));
  }

  // Never hide a code the server actually has (or the user just picked)
  // just because it's outside CCTLD_CODES's suggestion catalogue - same
  // "never a silently hidden zone" rule as rating-filter's displayCodes()
  // (main.js's own precedent for this exact shape, T-108).
  function displayCodes() {
    const extra = [...picked].filter((code) => !CCTLD_CODES.includes(code));
    return CCTLD_CODES.concat(extra);
  }

  function renderPicked() {
    pickedList.textContent = "";
    const codes = displayCodes().filter((code) => picked.has(code));
    emptyLine.hidden = codes.length > 0;
    codes.forEach((code) => {
      const li = document.createElement("li");
      const nm = document.createElement("span");
      nm.className = "rf-nm cc-nm";
      nm.textContent = `${code} — ${cctldLabel(code)}`;
      li.appendChild(nm);
      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "rf-x cc-x";
      removeBtn.textContent = "×";
      removeBtn.setAttribute("aria-label", t("common.removeAriaLabelTemplate", { code }));
      removeBtn.addEventListener("click", () => {
        picked.delete(code);
        renderPicked();
        renderMenu();
        resetArming();
      });
      li.appendChild(removeBtn);
      pickedList.appendChild(li);
    });
  }

  function visibleCodes() {
    const query = input.value.trim().toLowerCase();
    return displayCodes().filter((code) => {
      if (!query) {
        return true;
      }
      return (
        code.toLowerCase().includes(query) ||
        cctldLabel(code).toLowerCase().includes(query)
      );
    });
  }

  function renderMenu() {
    menu.textContent = "";
    const codes = visibleCodes();
    if (activeIndex >= codes.length) {
      activeIndex = codes.length - 1;
    }
    codes.forEach((code, index) => {
      const li = document.createElement("li");
      li.className = "rf-opt cc-opt";
      li.id = `cc-opt-${code}`;
      li.setAttribute("role", "option");
      const isPicked = picked.has(code);
      li.setAttribute("aria-selected", isPicked ? "true" : "false");
      if (isPicked) {
        li.classList.add("picked");
      }
      if (index === activeIndex) {
        li.classList.add("active");
      }
      const box = document.createElement("span");
      box.className = "rf-box cc-box";
      box.textContent = isPicked ? "✓" : "";
      li.appendChild(box);
      const nm = document.createElement("span");
      nm.className = "rf-nm cc-nm";
      nm.textContent = `${code} — ${cctldLabel(code)}`;
      li.appendChild(nm);
      // mousedown, not click: it fires before the input's blur handler
      // closes the menu.
      li.addEventListener("mousedown", (event) => {
        event.preventDefault();
        toggleCode(code);
      });
      menu.appendChild(li);
    });
    if (codes.length > 0 && activeIndex >= 0) {
      input.setAttribute("aria-activedescendant", `cc-opt-${codes[activeIndex]}`);
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  function toggleCode(code) {
    if (picked.has(code)) {
      picked.delete(code);
    } else {
      picked.add(code);
    }
    renderPicked();
    renderMenu();
    resetArming();
  }

  function openMenu() {
    if (!menu.hidden) {
      return;
    }
    menu.hidden = false;
    input.setAttribute("aria-expanded", "true");
    activeIndex = -1;
    renderMenu();
  }

  function closeMenu() {
    menu.hidden = true;
    input.setAttribute("aria-expanded", "false");
    activeIndex = -1;
    input.removeAttribute("aria-activedescendant");
  }

  input.addEventListener("focus", openMenu);
  input.addEventListener("input", () => {
    openMenu();
    activeIndex = -1;
    renderMenu();
  });
  input.addEventListener("blur", () => {
    // Delay so a mousedown on an option runs first.
    setTimeout(closeMenu, 120);
  });
  input.addEventListener("keydown", (event) => {
    const codes = visibleCodes();
    if (event.key === "ArrowDown") {
      event.preventDefault();
      openMenu();
      activeIndex = Math.min(activeIndex + 1, codes.length - 1);
      renderMenu();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      openMenu();
      activeIndex = Math.max(activeIndex - 1, 0);
      renderMenu();
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (!menu.hidden && activeIndex >= 0 && activeIndex < codes.length) {
        toggleCode(codes[activeIndex]);
        return;
      }
      // Typed-code fallback (Батч 5.3): the combobox catalogue
      // (CCTLD_CODES) is discoverability only, not the source of truth -
      // validate_cctld_code accepts any syntactically valid 2-letter code
      // server-side, so a code the menu has no entry for must still be
      // addable. Lowercased before toggling (the server always echoes
      // lowercase - "RU" and "ru" must never become two separate chips),
      // and the input is cleared BEFORE toggleCode() so the renderMenu()
      // inside it re-filters against an empty query in the same pass.
      const typed = input.value.trim().toLowerCase();
      if (/^[a-z]{2}$/.test(typed)) {
        input.value = "";
        toggleCode(typed);
      }
    } else if (event.key === "Escape") {
      closeMenu();
    }
  });

  // Resets the save-arm state on any edit to `picked` - GeoIP's own
  // resetArming precedent (input.addEventListener("input", resetArming)),
  // applied here to every mutation of `picked` (toggleCode/×), not just
  // Скасувати: without this, removing the just-added code that triggered
  // the arm would leave Підтвердити wired to a warning describing a state
  // that no longer exists.
  function resetArming() {
    confirmNotice.hidden = true;
    confirmRow.hidden = true;
    syncSaveBtn();
  }

  saveBtn.addEventListener("click", async () => {
    errorLine.textContent = "";
    if (hasAdditions()) {
      confirmNotice.hidden = false;
      confirmRow.hidden = false;
      saveBtn.hidden = true;
      announceConfirm(confirmNotice);
      return;
    }
    try {
      renderCctldBlock(await setCctldBlock([...picked]));
    } catch (err) {
      errorLine.textContent = t("cctldBlock.saveFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });
  cancelBtn.addEventListener("click", () => {
    resetArming();
    focusIfPresent(saveBtn);
  });
  confirmBtn.addEventListener("click", async () => {
    try {
      renderCctldBlock(await setCctldBlock([...picked]));
    } catch (err) {
      errorLine.textContent = t("cctldBlock.saveFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });

  renderPicked();
  syncSaveBtn();
  cctldBlockBody.appendChild(card);
}

function renderCctldBlockError(err) {
  cctldBlockBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("cctldBlock.heading");
  cctldBlockBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  cctldBlockBody.appendChild(panel);
}

async function refreshCctldBlock(mode) {
  const again = () => refreshCctldBlock(BACKGROUND);
  try {
    const data = await getStatus();
    paint(cctldBlockBody, mode, () => renderCctldBlock(data), again);
  } catch (err) {
    paint(cctldBlockBody, mode, () => renderCctldBlockError(err), again);
  }
}

// Батч 5.3: kicked off from renderTranslatedCards() only (see the comment by
// refreshOverrides() above) - no eager module-scope call, same reasoning as
// refreshGeoip() right below.

// T-77: GeoIP blocked-country list editor. Same isolation reasoning as the
// overrides/cache-config sections above - a country-code input the user is
// actively typing into must not lose its value to the unrelated 2s poll.
// SPEC.md §3.5's own explicit requirement is that the CDN over-blocking
// warning must appear on every addition, not sit as a permanent fixture (a
// permanent banner is functionally identical to no banner - the same trap
// this project's own T-56 status-indicator design and the now-reversed T-57
// notice already document, DECISIONS.md). So "Додати" arms a confirm step
// inline instead of adding immediately - the warning becomes visible only
// as part of that interaction, and a second click on the same code (or
// "Підтвердити додавання") is what actually sends the request.

async function getGeoip() {
  const response = await adminFetch("/admin/geoip");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function addGeoipCountry(country) {
  const response = await adminFetch("/admin/geoip/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ country }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function removeGeoipCountry(country) {
  const response = await adminFetch("/admin/geoip/remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ country }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// T-162/T-226(б): `DatabaseSource` wire strings → human labels. DB-IP Lite
// and MaxMind GeoLite2 are brand names, kept as-is in every locale; the
// other two are plain prose, resolved through t() at call time (not a
// module-level const - see cctldOverBlockingWarning()'s own comment on why).
function databaseSourceLabel(source) {
  switch (source) {
    case "DB_IP_LITE":
      return "DB-IP Lite";
    case "USER_COUNTRY":
      return t("geoip.sourceLabel.userCountry");
    case "GEO_LITE2":
      return "MaxMind GeoLite2";
    case "OTHER":
      return t("geoip.sourceLabel.other");
    default:
      return source;
  }
}


// One <datalist>, shared by every renderGeoip() call - native browser
// autocomplete on the free-text code input below (T-226(a)), never a
// replacement for validate_country_code's own server-side check. The node
// itself is built once (renderGeoip() re-appends the same node every call,
// it doesn't need a fresh one); its <option>s are rebuilt on every
// renderGeoip() call instead of once at module load (Батч 5.3) - unlike the
// old static per-code English-name map this replaced, a name from
// Intl.DisplayNames depends on CURRENT_LOCALE, so a locale switch must be
// able to change it.
const geoipCountryDatalist = document.createElement("datalist");
geoipCountryDatalist.id = "geoip-country-list";
function populateGeoipCountryDatalist() {
  geoipCountryDatalist.textContent = "";
  [...GEOIP_COUNTRY_CODES]
    .sort((a, b) => regionLabel(a).localeCompare(regionLabel(b), CURRENT_LOCALE))
    .forEach((code) => {
      const option = document.createElement("option");
      option.value = code;
      option.textContent = `${code} — ${regionLabel(code)}`;
      geoipCountryDatalist.appendChild(option);
    });
}

function geoipListItem(code) {
  const li = document.createElement("li");
  li.className = "override-item";
  const label = document.createElement("span");
  label.textContent = code;
  li.appendChild(label);
  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "override-remove";
  removeBtn.textContent = t("common.delete");
  removeBtn.addEventListener("click", async () => {
    try {
      // Renders the POST response directly (same as renderCacheConfig
      // below), not add-then-refetch - a re-GET always reports the live
      // state's own persisted:true and would silently hide a failed save
      // (advisor-caught during this task's own closing review).
      renderGeoip(await removeGeoipCountry(code));
    } catch (err) {
      renderGeoipError(err);
    }
  });
  li.appendChild(removeBtn);
  return li;
}

function renderGeoip(data) {
  geoipBody.textContent = "";
  populateGeoipCountryDatalist();

  const heading = document.createElement("h2");
  heading.textContent = t("geoip.heading");
  geoipBody.appendChild(heading);
  // UX-3: say what the card does before its database status lines.
  const intro = document.createElement("p");
  intro.className = "card-intro";
  intro.textContent = t("geoip.intro");
  geoipBody.appendChild(intro);

  // T-78: three distinct, always-visible lines - not a banner - for three
  // states that must not collapse into one another (advisor-caught while
  // planning this task): no database at all (filtering isn't happening,
  // regardless of blocked_countries below), a loaded database with a known
  // build date, and a loaded database whose own metadata has no build
  // date. `database_built_at_ms` is the publisher's own build time, not a
  // refresh-poll timestamp - see CLAUDE.md's T-75 note on why "last
  // updated" would be a misleading label here.
  const databaseStatus = document.createElement("p");
  databaseStatus.className = "geoip-database-status";
  if (!data.database_loaded) {
    databaseStatus.textContent = t("geoip.noDatabaseStatus");
  } else if (data.database_built_at_ms == null) {
    databaseStatus.textContent = t("geoip.unknownBuildDateStatus");
  } else {
    // Source-neutral date line - `database_source` (below) carries which
    // publisher's database this actually is (T-162); before that field
    // existed a hardcoded "(DB-IP)" here was wrong once T-80 landed.
    databaseStatus.textContent = t("geoip.buildDateTemplate", {
      date: new Date(data.database_built_at_ms).toLocaleString(),
    });
  }
  geoipBody.appendChild(databaseStatus);

  // T-162: which publisher's database is *actually* loaded right now,
  // classified server-side from the file's own metadata (not from which
  // source is configured - those diverge when MaxMind creds are set but
  // rejected). Omitted entirely when no database is loaded (the line above
  // already says so).
  if (data.database_source) {
    const sourceLine = document.createElement("p");
    sourceLine.className = "geoip-database-status";
    sourceLine.textContent = t("geoip.activeSourceTemplate", {
      source: databaseSourceLabel(data.database_source),
    });
    geoipBody.appendChild(sourceLine);
  }

  // Same "silent data loss" concern as #overrides-body's own persisted
  // warning (T-47).
  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    geoipBody.appendChild(notPersisted);
  }

  const addRow = document.createElement("div");
  addRow.className = "override-add-row";
  const input = document.createElement("input");
  input.type = "text";
  input.id = "geoip-add-country";
  input.name = "geoip-add-country";
  input.placeholder = "SE";
  // T-226(a): name-assisted autocomplete via the shared datalist above -
  // typing a country NAME (e.g. "Ukraine") needs more than 2 characters,
  // so the old maxLength=2 (back when only a bare code could be typed) is
  // now too short and would silently truncate the name before the browser
  // ever matches it against the datalist. Submission still only accepts a
  // 2-letter code (submitAdd's own regex below); selecting a datalist
  // <option> sets the input back to its 2-letter `value` automatically -
  // this is discoverability only, `validate_country_code` server-side is
  // still the real gate.
  input.maxLength = 64;
  input.setAttribute("list", geoipCountryDatalist.id);
  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.textContent = t("overrides.addButton");
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.textContent = t("common.cancel");
  cancelBtn.hidden = true;
  cancelBtn.dataset.pending = "";
  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  const warningLine = document.createElement("div");
  warningLine.className = "notice warn";
  warningLine.hidden = true;
  warningLine.textContent = t("geoip.overBlockingWarning");

  // Local to this one render's closure, not module state - a fresh
  // renderGeoip() call (after a successful add/remove) always starts
  // un-armed, and nothing else re-renders #geoip-body mid-interaction (this
  // section isn't touched by the unrelated 2s status poll, same as
  // overrides/cache-config above).
  let armedCode = null;

  function resetArming() {
    armedCode = null;
    warningLine.hidden = true;
    cancelBtn.hidden = true;
    addBtn.textContent = t("overrides.addButton");
  }
  cancelBtn.addEventListener("click", () => {
    resetArming();
    focusIfPresent(input);
  });
  input.addEventListener("input", resetArming);

  async function submitAdd() {
    const code = input.value.trim().toUpperCase();
    if (!code) {
      return;
    }
    // Client-side mirror of the server's own validate_country_code check -
    // belt and suspenders, not a replacement (the server still rejects an
    // invalid code independently).
    if (!/^[A-Z]{2}$/.test(code)) {
      errorLine.textContent = t("geoip.invalidCodeTemplate", { code });
      return;
    }
    errorLine.textContent = "";
    if (armedCode !== code) {
      armedCode = code;
      warningLine.hidden = false;
      cancelBtn.hidden = false;
      addBtn.textContent = t("geoip.confirmAddButton");
      return;
    }
    try {
      // Renders the POST response directly - see the remove handler's own
      // comment above for why add-then-refresh would silently hide a
      // failed save.
      renderGeoip(await addGeoipCountry(code));
    } catch (err) {
      errorLine.textContent = t("geoip.addFailedTemplate", {
        code,
        message: errorMessage(err),
      });
    }
  }
  addBtn.addEventListener("click", submitAdd);
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      submitAdd();
    }
  });

  addRow.appendChild(fieldLabel(t("geoip.addCountryAriaLabel"), input));
  addRow.appendChild(addBtn);
  addRow.appendChild(cancelBtn);
  addRow.appendChild(geoipCountryDatalist);
  geoipBody.appendChild(addRow);
  geoipBody.appendChild(warningLine);
  geoipBody.appendChild(errorLine);

  const list = document.createElement("ul");
  list.className = "override-list";
  data.blocked_countries.forEach((code) => list.appendChild(geoipListItem(code)));
  geoipBody.appendChild(data.blocked_countries.length > 0 ? list : emptyNote("geoip.listEmpty"));
}

function renderGeoipError(err) {
  geoipBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("geoip.heading");
  geoipBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  geoipBody.appendChild(panel);
}

async function refreshGeoip(mode) {
  const again = () => refreshGeoip(BACKGROUND);
  try {
    const data = await getGeoip();
    paint(geoipBody, mode, () => renderGeoip(data), again);
  } catch (err) {
    paint(geoipBody, mode, () => renderGeoipError(err), again);
  }
}

// Батч 5.3: no eager module-scope call here any more (there used to be one,
// unconditional, independent of DICTIONARY_READY) - the datalist's option
// labels now depend on CURRENT_LOCALE via regionLabel(), so this card joined
// renderTranslatedCards() below instead, the same "only reachable from
// renderTranslatedCards()" shape every other locale-dependent card already
// has. Calling both would double-fetch on first load.

// T-162/T-163: MaxMind GeoLite2 credentials card. Own fetch/render cycle (a
// license-key field the operator is typing must not be wiped by the 2s
// status poll), same pattern as the GeoIP card above. The POST response
// carries a `check` field - the result of one authenticated probe the
// service runs against MaxMind right after saving - so the operator learns
// immediately whether the credentials were accepted (Три Б: hand-editing the
// file gave no such signal). `refresh_health` is the complementary signal:
// whether the *stored* credentials are still being accepted at the scheduled
// 24h background refresh (a key can be revoked after it was accepted). A
// credentials change takes effect immediately - no dnsqb-service restart.

// Structural (cls) vs. textual (t() key) split - same reasoning as
// HERO_PRESENTATION (Батч 5.2): the object stays a plain lookup, the text
// itself is resolved fresh from the dictionary at call time.
const MAXMIND_CHECK_MESSAGES = {
  VERIFIED: { cls: "notice ok", key: "maxmind.check.verified" },
  REJECTED: { cls: "notice warn", key: "maxmind.check.rejected" },
  UNVERIFIED: { cls: "notice warn", key: "maxmind.check.unverified" },
};

async function getMaxmind() {
  const response = await adminFetch("/admin/geoip/maxmind");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function setMaxmind(accountId, licenseKey) {
  const response = await adminFetch("/admin/geoip/maxmind", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ account_id: accountId, license_key: licenseKey }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function clearMaxmind() {
  const response = await adminFetch("/admin/geoip/maxmind/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function renderMaxmind(data) {
  geoipMaxmindBody.textContent = "";

  const heading = document.createElement("h2");
  heading.textContent = t("maxmind.heading");
  geoipMaxmindBody.appendChild(heading);

  const state = document.createElement("p");
  state.className = "geoip-database-status";
  state.textContent = data.configured
    ? t("maxmind.configuredStatusTemplate", { accountId: data.account_id })
    : t("maxmind.notConfiguredStatus");
  geoipMaxmindBody.appendChild(state);

  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    // Батч 5.4: this card used to have its own, slightly different "not
    // persisted" wording (missing "застосовано") - reconciled onto the
    // shared key like every other card, not kept as a second source of
    // truth for the same notice.
    notPersisted.textContent = t("warning.notPersisted");
    geoipMaxmindBody.appendChild(notPersisted);
  }

  if (data.refresh_health === "AUTH_REJECTED") {
    const brokenLater = document.createElement("div");
    brokenLater.className = "notice warn";
    brokenLater.textContent = t("maxmind.authRejectedWarning");
    geoipMaxmindBody.appendChild(brokenLater);
  }

  const check = MAXMIND_CHECK_MESSAGES[data.check];
  if (check) {
    const line = document.createElement("div");
    line.className = check.cls;
    line.textContent = t(check.key);
    geoipMaxmindBody.appendChild(line);
  }

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");

  const accountInput = document.createElement("input");
  accountInput.type = "text";
  accountInput.id = "maxmind-account-id";
  accountInput.name = "maxmind-account-id";
  // Not translated (Батч 5.4): "account ID" is MaxMind's own dashboard field
  // name, in English on every locale of their own site - matching it here
  // is more useful to the operator than a translated paraphrase.
  accountInput.placeholder = "account ID";
  accountInput.setAttribute("aria-label", "account ID");
  const keyInput = document.createElement("input");
  keyInput.type = "password";
  keyInput.id = "maxmind-license-key";
  keyInput.name = "maxmind-license-key";
  keyInput.placeholder = t("maxmind.licenseKeyPlaceholder");
  keyInput.setAttribute("aria-label", t("maxmind.licenseKeyPlaceholder"));
  keyInput.autocomplete = "off";

  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.textContent = t("common.save");
  // T-228: saving runs a save-time probe against MaxMind (SERVICES.md/
  // dispatch.rs's own doc: "POST stores then runs a save-time probe -
  // check") - offline, that probe just times out and the existing
  // MAXMIND_CHECK_MESSAGES.FAILED text ("MaxMind відхилив креденшели
  // (401/403)") would misleadingly read as a bad key rather than no
  // network. Block before the request, name the real reason, instead of
  // showing a wrong diagnosis after a doomed fetch.
  if (lastNetworkStatus === "OFFLINE") {
    saveBtn.disabled = true;
    saveBtn.title = t("maxmind.offlineMessage");
  }
  saveBtn.addEventListener("click", async () => {
    if (lastNetworkStatus === "OFFLINE") {
      errorLine.textContent = t("maxmind.offlineMessage");
      return;
    }
    const accountId = accountInput.value.trim();
    const licenseKey = keyInput.value.trim();
    if (!accountId || !licenseKey) {
      errorLine.textContent = t("maxmind.bothFieldsRequired");
      return;
    }
    errorLine.textContent = "";
    try {
      renderMaxmind(await setMaxmind(accountId, licenseKey));
    } catch (err) {
      errorLine.textContent = t("maxmind.saveFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });

  // <form>, not <div>: a bare password field outside any <form> can't be
  // offered to the browser's own password manager (found live in
  // smoke-testing 2026-09-22 - Chrome's own console warns about exactly
  // this). No native submit button exists, so an implicit Enter-key
  // submission is neutralized rather than left to reload the page.
  const addRow = document.createElement("form");
  addRow.className = "override-add-row";
  addRow.addEventListener("submit", (event) => event.preventDefault());
  addRow.appendChild(accountInput);
  addRow.appendChild(keyInput);
  addRow.appendChild(saveBtn);

  if (data.configured) {
    let armed = false;
    const clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.textContent = t("maxmind.clearButton");
    clearBtn.addEventListener("click", async () => {
      if (!armed) {
        armed = true;
        clearBtn.textContent = t("maxmind.confirmClearButton");
        return;
      }
      armed = false;
      try {
        renderMaxmind(await clearMaxmind());
      } catch (err) {
        errorLine.textContent = t("maxmind.clearFailedTemplate", {
          message: errorMessage(err),
        });
      }
    });
    disarmOnLeave(clearBtn, () => {
      armed = false;
      clearBtn.textContent = t("maxmind.clearButton");
    });
    addRow.appendChild(clearBtn);
  }

  geoipMaxmindBody.appendChild(addRow);
  geoipMaxmindBody.appendChild(errorLine);
}

function renderMaxmindError(err) {
  geoipMaxmindBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("maxmind.heading");
  geoipMaxmindBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  geoipMaxmindBody.appendChild(panel);
}

async function refreshMaxmind(mode) {
  const again = () => refreshMaxmind(BACKGROUND);
  try {
    const data = await getMaxmind();
    paint(geoipMaxmindBody, mode, () => renderMaxmind(data), again);
  } catch (err) {
    paint(geoipMaxmindBody, mode, () => renderMaxmindError(err), again);
  }
}

// Батч 5.4: no eager module-scope call here any more (there used to be
// one) - renderMaxmind() now calls t(), so this card joined
// renderTranslatedCards() above instead, same "only reachable from
// renderTranslatedCards()" shape Батч 5.3 already established for
// refreshGeoip()/refreshCctldBlock(). Calling both would double-fetch.

// T-46/T-54: query log screen. Same isolation reasoning as the two sections
// above (#log-body, own fetch/render cycle, not on the 2s poll) - but unlike
// them, this one also has no timer of its own: a log table re-rendering
// under a reader every couple seconds (losing scroll position, wiping an
// expanded voter-detail row) would be actively worse than a stale view with
// a manual "Оновити" button. Driven by an explicit call at the bottom, plus
// re-fetches after a filter change or a successful "очистити лог".

async function getLog(params) {
  const response = await adminFetch(`/admin/log?${params.toString()}`);
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function clearLog() {
  const response = await adminFetch("/admin/log/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!response.ok) {
    throw await responseError(response);
  }
}

// DECISION_LABELS/DECISION_SOURCE_LABELS/QTYPE_LABELS/VOTER_STATUS_LABELS
// (below) were plain string lookups before Батч 5.4 - now functions, same
// reasoning as databaseSourceLabel()/cctldOverBlockingWarning(): the text
// must come from t() fresh at render time, not be frozen at module-parse
// time before the dictionary is ready. `cls` stays structural, unaffected.
function decisionLabel(decision) {
  switch (decision) {
    case "ALLOWED":
      return { text: t("log.decision.allowed"), cls: "good" };
    case "BLOCKED":
      return { text: t("log.decision.blocked"), cls: "bad" };
    case "FAILED":
      return { text: t("log.decision.failed"), cls: "warn" };
    default:
      return { text: decision, cls: "" };
  }
}
// ALLOWLIST/BLOCKLIST/QUORUM/GEOIP are product/technical names, kept as-is
// in every locale.
// UX-3: a blocked quorum row names the providers that blocked it, so the
// reason is readable without opening "Details".
function logSourceText(entry) {
  // T-298: an allowed quorum row is the ordinary case; "Filters" on every
  // such row was noise. The row still says "Allowed".
  if (entry.decision === "ALLOWED" && entry.decision_source === "QUORUM") {
    return "";
  }
  const label = decisionSourceLabel(entry.decision_source);
  if (entry.decision !== "BLOCKED" || entry.decision_source !== "QUORUM") {
    return label;
  }
  const blockers = entry.voters
    .filter((voter) => voter.status.status === "BLOCK")
    .map((voter) => providerNames.get(voter.provider_name) || voter.provider_name);
  return blockers.length > 0
    ? t("log.blockedByTemplate", { providers: blockers.join(", ") })
    : label;
}

function decisionSourceLabel(source) {
  switch (source) {
    case "ALLOWLIST":
      return t("log.source.allowlist");
    case "BLOCKLIST":
      return t("log.source.blocklist");
    case "BLOCKLIST_BUNDLE":
      return t("log.source.blocklistBundle");
    case "CACHE":
      return t("log.source.cache");
    case "QUORUM":
      return t("log.source.quorum");
    case "BASELINE_FALLBACK":
      return t("log.source.baselineFallback");
    case "CCTLD_BLOCK":
      return t("log.source.cctldBlock");
    case "RATING_FILTER":
      return t("log.source.ratingFilter");
    case "GEOIP":
      return t("log.source.geoip");
    default:
      return source;
  }
}
// A/AAAA/HTTPS_SVCB are technical abbreviations, kept as-is (GLOSSARY.md).
function qtypeLabel(qtype) {
  if (qtype === "A" || qtype === "AAAA" || qtype === "HTTPS_SVCB") {
    return qtype;
  }
  if (qtype === "OTHER") {
    return t("log.qtype.other");
  }
  return qtype;
}
// VoterVerdictView's seven wire values (admin.rs) - PENDING is declared on
// the DTO but structurally never produced by this read-only route (reserved
// for a future live-updating log view that doesn't exist yet), kept here
// anyway so an unrecognized status never renders as literally nothing.
function voterStatusLabel(status) {
  switch (status) {
    case "PENDING":
      return t("log.voterStatus.pending");
    case "BLOCK":
      return t("log.voterStatus.block");
    case "ALLOW":
      return t("log.voterStatus.allow");
    case "TIMEOUT":
      return t("log.voterStatus.timeout");
    case "ERROR":
      return t("log.voterStatus.error");
    case "CANCELED":
      return t("log.voterStatus.canceled");
    case "DISABLED":
      return t("log.voterStatus.disabled");
    default:
      return status;
  }
}
// id -> display_name from /admin/providers (filled by syncLogVoterOptions),
// the same name the Providers card shows; an id not (yet) known falls back
// to its raw wire id.
const providerNames = new Map();

// Built via DOM methods only, same discipline as overrideListItem above -
// `domain`/`voter.status.message` are both untrusted (a domain from live DNS
// traffic; `message` is currently always a fixed coarse error-kind label
// server-side, but nothing about this DTO's shape guarantees that stays
// true) and admin_ui.rs's own module doc comment names exactly this screen
// as the one that must not relax into innerHTML string interpolation.
function voterDetailList(voters) {
  const ul = document.createElement("ul");
  ul.className = "log-voter-list";
  voters.forEach((voter) => {
    const li = document.createElement("li");
    const provider = document.createElement("span");
    provider.className = "log-voter-provider";
    provider.textContent = providerNames.get(voter.provider_name) || voter.provider_name;
    li.appendChild(provider);
    const status = document.createElement("span");
    let text = voterStatusLabel(voter.status.status);
    if (voter.status.status === "ALLOW") {
      text += ` ${t("log.voterIpCountTemplate", { count: voter.status.ip_count })}`;
    } else if (voter.status.status === "ERROR") {
      text += t("log.voterErrorMessageTemplate", { message: voter.status.message });
    }
    status.textContent = text;
    li.appendChild(status);
    ul.appendChild(li);
  });
  return ul;
}

// T-297: a browser asks A and AAAA for the same name at once; the pair with
// the same outcome reads as one row. Only near neighbours (other names come
// in between) and only seconds apart, so a later repeat stays its own row.
const LOG_PAIR_WINDOW_MS = 2000;
const LOG_PAIR_LOOKAHEAD = 4;
const ADDRESS_QTYPES = ["A", "AAAA"];
function logRows(entries) {
  const rows = [];
  const taken = new Set();
  entries.forEach((entry, i) => {
    if (taken.has(i)) {
      return;
    }
    const end = Math.min(entries.length, i + 1 + LOG_PAIR_LOOKAHEAD);
    for (let j = i + 1; ADDRESS_QTYPES.includes(entry.qtype) && j < end; j++) {
      const other = entries[j];
      if (
        !taken.has(j) &&
        other.domain === entry.domain &&
        ADDRESS_QTYPES.includes(other.qtype) &&
        other.qtype !== entry.qtype &&
        other.decision === entry.decision &&
        other.decision_source === entry.decision_source &&
        Math.abs(other.timestamp_ms - entry.timestamp_ms) <= LOG_PAIR_WINDOW_MS
      ) {
        taken.add(j);
        rows.push(entry.qtype === "A" ? [entry, other] : [other, entry]);
        return;
      }
    }
    rows.push([entry]);
  });
  return rows;
}

// T-298: a visible caption for a form control (a placeholder alone vanishes
// once something is typed); the <label> also names the control.
function fieldLabel(text, control) {
  const label = document.createElement("label");
  label.className = "field-label";
  const caption = document.createElement("span");
  caption.textContent = text;
  label.appendChild(caption);
  label.appendChild(control);
  return label;
}

// A pair's per-provider answers, one list per record type.
function pairDetail(row) {
  const box = document.createElement("div");
  row.forEach((item) => {
    if (item.voters.length === 0) {
      return;
    }
    const label = document.createElement("p");
    label.className = "log-voter-qtype";
    label.textContent = qtypeLabel(item.qtype);
    box.appendChild(label);
    box.appendChild(voterDetailList(item.voters));
  });
  return box;
}

// One row: a single entry, or an A/AAAA pair (A first). The row's time is
// the newer one's; its actions act on the shared domain.
function logItem(row) {
  const entry = row[0];
  const newest = row.reduce((a, b) => (b.timestamp_ms > a.timestamp_ms ? b : a));
  const li = document.createElement("li");
  li.className = entry.decision === "BLOCKED" ? "log-item is-blocked" : "log-item";

  const line = document.createElement("div");
  line.className = "log-item-row";

  const time = document.createElement("span");
  time.className = "log-item-time";
  time.textContent = new Date(newest.timestamp_ms).toLocaleString();
  line.appendChild(time);

  const domain = document.createElement("span");
  domain.className = "log-item-domain";
  domain.textContent = entry.domain;
  // UX-2 (WCAG 2.4.6): every row has the same button labels; the domain is
  // what tells them apart to a screen reader.
  domain.id = `log-domain-${entry.seq}`;
  line.appendChild(domain);

  const qtype = document.createElement("span");
  qtype.className = "log-item-badge";
  qtype.textContent = row.map((item) => qtypeLabel(item.qtype)).join(" + ");
  line.appendChild(qtype);

  // T-161: informational country of the first resolved IP - deliberately
  // suppressed on a GEOIP-decision row, where entry.geoip_country (the IP
  // that actually matched the blocked-country list, not necessarily the
  // first one) is the meaningful value; showing this badge there would read
  // as the block reason when it might not be. geoip_country itself still has
  // no UI consumer (a pre-existing gap since T-79, named not fixed here).
  if (entry.resolved_ip_country != null && entry.decision_source !== "GEOIP") {
    const geoBadge = document.createElement("span");
    geoBadge.className = "log-item-badge";
    geoBadge.title = t("log.resolvedIpCountryTitle");
    geoBadge.textContent = entry.resolved_ip_country;
    line.appendChild(geoBadge);
  }

  const decision = decisionLabel(entry.decision);
  const decisionBadge = document.createElement("span");
  decisionBadge.className = `log-item-badge log-item-decision ${decision.cls}`;
  decisionBadge.textContent = decision.text;
  line.appendChild(decisionBadge);

  const source = document.createElement("span");
  source.className = "log-item-source";
  source.textContent = logSourceText(entry);
  line.appendChild(source);

  const latency = document.createElement("span");
  latency.className = "log-item-latency";
  latency.textContent = t("log.latencyTemplate", {
    ms: Math.max(...row.map((item) => item.latency_ms)),
  });
  line.appendChild(latency);

  li.appendChild(line);

  const actions = document.createElement("div");
  actions.className = "log-item-actions";

  // Row-level "add in one click" (T-46) - reuses the already-established
  // addOverride() from the T-47 section above rather than a second copy of
  // the same POST /admin/overrides/add call.
  // UX-3: one action per row, the one that undoes what happened - a blocked
  // domain can be allowed, an allowed one blocked; a failed lookup has none.
  const rowLists = { BLOCKED: ["allowlist"], ALLOWED: ["blocklist"] }[entry.decision] || [];
  rowLists.forEach((list) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent =
      list === "allowlist"
        ? t("log.addToAllowlistButton")
        : t("log.addToBlocklistButton");
    btn.setAttribute("aria-describedby", domain.id);
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await addOverride(entry.domain, list);
        btn.textContent = t("log.addedConfirmation");
        // Deliberately re-renders #overrides-body (unlike the unrelated 2s
        // status poll T-47's own comment guards against) - the user just
        // caused this exact mutation from this row, so showing the new
        // entry/conflict highlight immediately is the point. If they have
        // in-progress text in the override "add domain" input, it's lost;
        // accepted as a reasonable trade for the immediate feedback.
        await refreshOverrides();
      } catch (err) {
        btn.disabled = false;
        btn.textContent = t("error.generic", {
          message: errorMessage(err),
        });
        announceStatus(btn.textContent);
      }
    });
    actions.appendChild(btn);
  });

  if (row.some((item) => item.voters.length > 0)) {
    const detailBtn = document.createElement("button");
    detailBtn.type = "button";
    detailBtn.textContent = t("log.detailsButton");
    const detail = row.length === 1 ? voterDetailList(entry.voters) : pairDetail(row);
    detail.hidden = true;
    detail.dataset.pending = "";
    detail.id = `log-detail-${entry.seq}`;
    detailBtn.setAttribute("aria-describedby", domain.id);
    detailBtn.setAttribute("aria-controls", detail.id);
    detailBtn.setAttribute("aria-expanded", "false");
    detailBtn.addEventListener("click", () => {
      detail.hidden = !detail.hidden;
      detailBtn.setAttribute("aria-expanded", String(!detail.hidden));
      detailBtn.textContent = detail.hidden
        ? t("log.detailsButton")
        : t("log.hideDetailsButton");
    });
    actions.appendChild(detailBtn);
    li.appendChild(actions);
    li.appendChild(detail);
  } else {
    li.appendChild(actions);
  }

  return li;
}

// T-279: the newest LOG_FETCH_LIMIT matches (the service's MAX_LOG_LIMIT,
// checked by an admin_ui.rs test) come back in one request and are paged
// here, LOG_PAGE_SIZE rows at a time, so neither the list nor the card grows
// with the log. T-291: a longer window holds more than one request's worth;
// "Older" on the last fetched page asks for the next chunk with
// ?before_seq= (the oldest shown entry's seq).
const LOG_FETCH_LIMIT = 1000;
const LOG_PAGE_SIZE = 20;
let logPage = 0; // 0 = newest
let logEntriesNewestFirst = [];
let logHasOlder = false;
// The rendered page's list and whether a pushed log change was held back
// while the reader was away from the newest rows.
let currentLogList = null;
let logUpdateMissed = false;

// Rows pushed in at the top would shift what the reader is looking at, and a
// re-render would throw their place (and keyboard focus) away: an older page,
// the page scrolled past the list's top (UX-1 dropped the list's own scroll),
// or focus on a row control all hold new entries back.
function logReaderAway() {
  if (logPage > 0) {
    return true;
  }
  if (currentLogList === null) {
    return false;
  }
  const active = document.activeElement;
  if (active && currentLogList.contains(active)) {
    return true;
  }
  return currentLogList.getBoundingClientRect().top < 0;
}
// Coming back to the newest rows releases a held-back update.
function releaseHeldLogUpdate() {
  renderLogLiveMarker();
  if (logUpdateMissed && !logReaderAway()) {
    refreshLog(BACKGROUND);
  }
}
document.addEventListener("scroll", releaseHeldLogUpdate, { passive: true });

// UX re-review: an open "?" help floats over the content below it, so it
// closes like a popover - Escape (focus back to its "?") or a click elsewhere.
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") {
    return;
  }
  document.querySelectorAll(".field-help[open]").forEach((help) => {
    help.open = false;
    if (help.contains(document.activeElement)) {
      focusIfPresent(help.querySelector("summary"));
    }
  });
});
document.addEventListener("click", (event) => {
  document.querySelectorAll(".field-help[open]").forEach((help) => {
    if (!help.contains(event.target)) {
      help.open = false;
    }
  });
});

function currentLogQuery() {
  const params = new URLSearchParams();
  params.set("limit", String(LOG_FETCH_LIMIT));
  const domain = document.getElementById("log-search").value.trim();
  if (domain) {
    params.set("domain_contains", domain);
  }
  const decision = document.getElementById("log-decision").value;
  if (decision) {
    params.set("decision", decision);
  }
  const voter = document.getElementById("log-voter").value;
  if (voter) {
    params.set("voter", voter);
  }
  return params;
}

// The filter row (search box, two selects, buttons) is built exactly once,
// not rebuilt on every refresh - live-verified via Chrome that the naive
// "rebuild everything from the fetch response" approach the sibling
// sections (overrides/cache-config) use has two real bugs here that it
// doesn't have there: (1) the very first refreshLog() call runs before any
// data-driven render has ever happened, so currentLogQuery() would read
// from elements that don't exist yet (`#log-search` etc.) - a null-deref,
// not a hypothetical; (2) even past the first call, wiping and recreating
// `<input id="log-search">` on every refresh would reset the user's
// in-progress search text/dropdown selection right after they triggered the
// very refresh that's supposed to show its result. Only `#log-results`
// (entries/empty-state/truncated-notice/error) is data-dependent and gets
// rebuilt; the filter chrome around it is permanent.
const logResults = document.createElement("div");
// T-242: says whether new entries appear on their own (see logLiveText()).
const logLiveLine = document.createElement("p");
logLiveLine.className = "log-live";

// T-291: how long the log is kept. Rebuilt from every status (render()),
// except while one of its confirm rows is open - a pending choice must not
// be wiped by the next status push.
const logRetentionBox = document.createElement("div");
logRetentionBox.className = "log-retention";
const LOG_RETENTIONS = ["24h", "3d", "7d", "30d"];
let lastLogPolicy = null;
let logRetentionPrompt = null;
let logRetentionError = null;

async function setLogPolicy(retention, persist) {
  const response = await adminFetch("/admin/query-log-policy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ retention, persist }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function logPolicyFrom(status) {
  return {
    retention: status.query_log_retention || "24h",
    persist: Boolean(status.encrypted_persistence && status.encrypted_persistence.query_log),
    disk: status.query_log_disk || "OFF",
  };
}

function renderLogRetention(status) {
  if (status) {
    lastLogPolicy = logPolicyFrom(status);
  }
  if (!lastLogPolicy || logRetentionPrompt !== null) {
    return;
  }
  // UX-2 (WCAG 2.4.3): status frames arrive about once a second; rebuilding
  // unchanged radios each time threw keyboard focus out of the group.
  const signature = [JSON.stringify(lastLogPolicy), logRetentionError || "", CURRENT_LOCALE].join("|");
  if (logRetentionBox.dataset.rendered === signature) {
    return;
  }
  keepFocus(() => buildLogRetention(lastLogPolicy));
  logRetentionBox.dataset.rendered = signature;
}

function buildLogRetention(policy) {
  logRetentionBox.textContent = "";
  const choice = document.createElement("fieldset");
  choice.className = "log-retention-choice";
  const legend = document.createElement("legend");
  legend.textContent = t("log.retention.legend");
  choice.appendChild(legend);
  LOG_RETENTIONS.forEach((value) => {
    const label = document.createElement("label");
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "log-retention";
    radio.id = `log-retention-${value}`;
    radio.value = value;
    radio.checked = value === policy.retention;
    radio.addEventListener("change", () => chooseLogRetention(value));
    const text = document.createElement("span");
    text.textContent = ` ${t(`log.retention.option.${value}`)}`;
    label.appendChild(radio);
    label.appendChild(text);
    choice.appendChild(label);
  });
  logRetentionBox.appendChild(choice);

  const state = document.createElement("p");
  state.className = policy.disk === "FAILED" ? "override-error" : "log-live";
  if (policy.disk === "FAILED") {
    state.textContent = t("log.retention.diskFailed");
  } else if (policy.disk === "ACTIVE") {
    state.textContent = t("log.retention.onDisk");
  } else if (policy.disk === "LEFTOVER") {
    state.textContent = t("log.retention.leftover");
  } else if (policy.retention !== "24h") {
    // Hand-edited: a long window with no disk ends at the next restart.
    state.className = "override-error";
    state.setAttribute("role", "status");
    state.textContent = t("log.retention.memoryOnlyLong");
  } else {
    state.textContent = t("log.retention.memoryOnly");
  }
  logRetentionBox.appendChild(state);
  // At 24h with the disk on, the 24h radio is already checked, so this is
  // the only way to stop storing (and erase) without a detour through 3d.
  const stopAt24h = policy.persist && policy.retention === "24h";
  if (policy.disk === "LEFTOVER" || stopAt24h) {
    const erase = document.createElement("button");
    erase.type = "button";
    erase.textContent = t("log.retention.eraseButton");
    // Erasing leftovers means persist=false, which the route refuses for a
    // window over 24h (a hand-edited 7d memory-only log) - so this resets to
    // 24h, the window such a log actually has after the next restart.
    erase.addEventListener("click", () => showLogRetentionPrompt("leftover", "24h"));
    logRetentionBox.appendChild(erase);
  }
  if (logRetentionError) {
    const error = document.createElement("div");
    error.className = "override-error";
    error.setAttribute("role", "status");
    error.textContent = logRetentionError;
    logRetentionBox.appendChild(error);
  }
}

// Three Б: storing browsing history on disk, or erasing it, is confirmed on
// the event itself - never an always-on banner.
function chooseLogRetention(value) {
  const policy = lastLogPolicy;
  if (!policy) {
    return;
  }
  logRetentionError = null;
  const needsDisk = value !== "24h";
  const shorter = LOG_RETENTIONS.indexOf(value) < LOG_RETENTIONS.indexOf(policy.retention);
  if (needsDisk && !policy.persist) {
    showLogRetentionPrompt("disk", value);
  } else if (!needsDisk && policy.persist) {
    showLogRetentionPrompt("erase", value);
  } else if (shorter && policy.persist) {
    // The next flush deletes the days past the new window from disk.
    showLogRetentionPrompt("shrink", value);
  } else {
    applyLogPolicy(value, policy.persist);
  }
}

function showLogRetentionPrompt(kind, value) {
  logRetentionPrompt = kind;
  logRetentionBox.dataset.rendered = "";
  logRetentionBox.textContent = "";
  const notice = document.createElement("div");
  notice.className = "notice warn";
  const question = {
    disk: "log.retention.confirmDisk",
    erase: "log.retention.eraseQuestion",
    shrink: "log.retention.shrinkQuestion",
    leftover: "log.retention.eraseLeftoverQuestion",
  };
  notice.textContent = t(question[kind]);
  logRetentionBox.appendChild(notice);
  const row = document.createElement("div");
  row.className = "rf-confirm-row";
  row.dataset.pending = "";
  const button = (text, onClick, primary) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = text;
    if (primary) {
      b.className = "rf-confirm";
    }
    b.addEventListener("click", onClick);
    row.appendChild(b);
  };
  const cancel = () => {
    logRetentionPrompt = null;
    renderLogRetention();
    focusIfPresent(document.getElementById(`log-retention-${lastLogPolicy.retention}`));
  };
  button(t("common.cancel"), cancel);
  row.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      cancel();
    }
  });
  if (kind === "disk") {
    button(t("log.retention.confirmDiskButton"), () => applyLogPolicy(value, true), true);
  } else if (kind === "shrink") {
    button(t("log.retention.shrinkButton"), () => applyLogPolicy(value, true), true);
  } else {
    if (kind === "erase") {
      button(t("log.retention.keepButton"), () => applyLogPolicy(value, true));
    }
    button(t("log.retention.eraseButton"), () => applyLogPolicy(value, false), true);
  }
  logRetentionBox.appendChild(row);
  announceConfirm(notice);
}

async function applyLogPolicy(retention, persist) {
  logRetentionPrompt = null;
  try {
    const status = await setLogPolicy(retention, persist);
    logRetentionError =
      status.persisted === false && status.query_log_disk !== "FAILED"
        ? t("warning.notPersisted")
        : null;
    render(status);
  } catch (err) {
    logRetentionError = t("error.generic", { message: errorMessage(err) });
    renderLogRetention();
  }
}

function buildLogFilterRow() {
  logBody.textContent = "";

  logBody.appendChild(cardHeading(t("log.heading"), "logFilters"));
  // UX-3: "Clear log" sits with the retention choice - both are about what
  // is kept, not about what is shown.
  const manage = document.createElement("div");
  manage.className = "log-manage";
  manage.appendChild(logRetentionBox);
  logBody.appendChild(manage);
  renderLogRetention();

  const filterRow = document.createElement("div");
  filterRow.className = "log-filter-row";

  const search = document.createElement("input");
  search.type = "text";
  search.id = "log-search";
  search.placeholder = t("log.searchPlaceholder");
  search.setAttribute("aria-label", t("log.searchPlaceholder"));
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      refreshLog();
    }
  });
  filterRow.appendChild(search);

  const decisionSelect = document.createElement("select");
  decisionSelect.id = "log-decision";
  decisionSelect.setAttribute("aria-label", t("log.decisionFilterLabel"));
  // Батч 5.4: options now read through the same decisionLabel() keys as
  // logItem()'s badges (log.decision.*), not a second, independently
  // maintained literal array - Explore's own survey flagged this exact
  // duplication before the migration.
  const allDecisionsOpt = document.createElement("option");
  allDecisionsOpt.value = "";
  allDecisionsOpt.textContent = t("log.allDecisionsOption");
  decisionSelect.appendChild(allDecisionsOpt);
  ["ALLOWED", "BLOCKED", "FAILED"].forEach((value) => {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = decisionLabel(value).text;
    decisionSelect.appendChild(opt);
  });
  decisionSelect.addEventListener("change", () => {
    syncBlockedOnlyChip();
    refreshLog();
  });
  filterRow.appendChild(decisionSelect);

  // UX-3: the page's most common question is "why was this blocked?".
  logBlockedChip = document.createElement("button");
  logBlockedChip.type = "button";
  logBlockedChip.id = "log-blocked-only";
  logBlockedChip.className = "chip";
  logBlockedChip.textContent = t("log.blockedOnlyChip");
  logBlockedChip.addEventListener("click", () => {
    showBlockedInLog(decisionSelect.value !== "BLOCKED");
  });
  filterRow.insertBefore(logBlockedChip, filterRow.firstChild);
  syncBlockedOnlyChip();

  const voterSelect = document.createElement("select");
  voterSelect.id = "log-voter";
  voterSelect.setAttribute("aria-label", t("log.providerFilterLabel"));
  // T-72/T-73: options are filled in by syncLogVoterOptions() from the live
  // /admin/providers response (every built-in preset + any active custom
  // entry), not hardcoded - the provider list is now runtime state. Starts
  // with just the "all" option so the element exists for currentLogQuery()
  // even before the providers fetch resolves.
  const allVoters = document.createElement("option");
  allVoters.value = "";
  allVoters.textContent = t("log.allVotersOption");
  voterSelect.appendChild(allVoters);
  voterSelect.addEventListener("change", refreshLog);
  filterRow.appendChild(voterSelect);

  const searchBtn = document.createElement("button");
  searchBtn.type = "button";
  searchBtn.textContent = t("log.searchButton");
  searchBtn.addEventListener("click", refreshLog);
  filterRow.appendChild(searchBtn);

  // Only while live updates are off: then nothing else re-fetches the log.
  logRefreshBtn = document.createElement("button");
  logRefreshBtn.type = "button";
  logRefreshBtn.textContent = t("log.refreshButton");
  logRefreshBtn.hidden = pushLive;
  logRefreshBtn.addEventListener("click", refreshLog);
  filterRow.appendChild(logRefreshBtn);

  // Two-step confirm instead of a blocking window.confirm() (no precedent
  // for one anywhere else on this page, and a native dialog can't be styled
  // to explain the consequence the way this project's other destructive
  // actions - dnsqb-tray's "Зупинити фільтрацію" - already do).
  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.textContent = t("log.clearLogButton");
  let confirming = false;
  clearBtn.addEventListener("click", async () => {
    if (!confirming) {
      confirming = true;
      clearBtn.textContent = t("log.confirmClearLogButton");
      return;
    }
    confirming = false;
    try {
      await clearLog();
      await refreshLog();
    } catch (err) {
      renderLogError(err);
    } finally {
      // Live-verified gap: without this, a successful clear left the button
      // permanently reading "Точно очистити?" - misleadingly implying a
      // confirmation was still pending even though the action already
      // completed.
      clearBtn.textContent = t("log.clearLogButton");
    }
  });
  disarmOnLeave(clearBtn, () => {
    if (confirming) {
      confirming = false;
      clearBtn.textContent = t("log.clearLogButton");
    }
  });
  clearBtn.className = "log-clear";
  manage.appendChild(clearBtn);

  logBody.appendChild(filterRow);
  logBody.appendChild(logLiveLine);
  logBody.appendChild(logResults);
  renderLogLiveMarker();
}

// T-242: new entries are pushed only to the first page (an older page
// would shift under the reader) and only while the push stream is up.
function logLiveText() {
  if (!pushLive) {
    return t("log.liveOff", { button: t("log.refreshButton") });
  }
  return logReaderAway() ? t("log.livePaused") : t("log.liveOn");
}

function renderLogLiveMarker() {
  logLiveLine.textContent = logLiveText();
  if (logRefreshBtn) {
    logRefreshBtn.hidden = pushLive;
  }
}

let logRefreshBtn = null;
let logBlockedChip = null;
function syncBlockedOnlyChip() {
  const select = document.getElementById("log-decision");
  if (logBlockedChip && select) {
    logBlockedChip.setAttribute("aria-pressed", String(select.value === "BLOCKED"));
  }
}
// The chip, and the "blocked" figure in the stats, both land here.
function showBlockedInLog(on) {
  const select = document.getElementById("log-decision");
  if (!select) {
    return;
  }
  select.value = on ? "BLOCKED" : "";
  syncBlockedOnlyChip();
  logPage = 0;
  refreshLog();
}

function renderLog(data) {
  logResults.textContent = "";
  currentLogList = null;
  // Newest first for reading, even though the backend returns oldest-first
  // within the kept window (dispatch::serve_admin_log's own doc comment).
  logEntriesNewestFirst = [...data.entries].reverse();
  logHasOlder = Boolean(data.truncated);

  if (data.entries.length === 0) {
    const empty = document.createElement("p");
    empty.className = "log-empty";
    empty.textContent = t("log.emptyResults");
    logResults.appendChild(empty);
    return;
  }

  const pageSlot = document.createElement("div");
  logResults.appendChild(pageSlot);
  renderLogPage(pageSlot);
}

function logPageCount() {
  return Math.max(1, Math.ceil(logRows(logEntriesNewestFirst).length / LOG_PAGE_SIZE));
}

// T-279: one page of the already-fetched window, plus the pager.
function renderLogPage(slot) {
  logPage = Math.min(Math.max(logPage, 0), logPageCount() - 1);
  slot.textContent = "";
  const list = document.createElement("ul");
  list.className = "log-list";
  currentLogList = list;
  logUpdateMissed = false;
  list.addEventListener("focusout", () => setTimeout(releaseHeldLogUpdate, 0));
  logRows(logEntriesNewestFirst)
    .slice(logPage * LOG_PAGE_SIZE, (logPage + 1) * LOG_PAGE_SIZE)
    .forEach((row) => list.appendChild(logItem(row)));
  slot.appendChild(list);
  const pages = logPageCount();
  if (pages > 1 || logHasOlder) {
    const pager = document.createElement("div");
    pager.className = "log-pager";
    const newer = document.createElement("button");
    newer.type = "button";
    newer.id = "log-page-newer";
    newer.textContent = t("log.pageNewer");
    newer.disabled = logPage === 0;
    const status = document.createElement("span");
    status.setAttribute("role", "status");
    status.textContent = t("log.pageStatus", { page: logPage + 1, pages });
    const older = document.createElement("button");
    older.type = "button";
    older.id = "log-page-older";
    older.textContent = t("log.pageOlder");
    const onLastPage = logPage >= pages - 1;
    older.disabled = onLastPage && !logHasOlder;
    newer.addEventListener("click", () => showLogPage(logPage - 1, slot));
    older.addEventListener("click", () =>
      onLastPage ? loadOlderLog(slot) : showLogPage(logPage + 1, slot),
    );
    pager.appendChild(newer);
    pager.appendChild(status);
    pager.appendChild(older);
    slot.appendChild(pager);
  }
  renderLogLiveMarker();
}

function showLogPage(page, slot) {
  logPage = page;
  if (logPage <= 0) {
    // Back on the newest page: catch up on whatever arrived meanwhile.
    refreshLog().then(keepPagerFocus);
    return;
  }
  renderPagedLog(slot);
}

// UX-2 (WCAG 2.4.3): paging keeps focus on the pager; when the button just
// used turns disabled (first/last page), focus moves to the other one.
function renderPagedLog(slot) {
  keepFocus(() => renderLogPage(slot));
  keepPagerFocus();
}
function keepPagerFocus() {
  const active = document.activeElement;
  const onPager = Boolean(active && active.id && active.id.startsWith("log-page-"));
  if ((onPager && !active.disabled) || (!onPager && active && active !== document.body)) {
    return;
  }
  const other = ["log-page-older", "log-page-newer"]
    .map((id) => document.getElementById(id))
    .find((el) => el && !el.disabled);
  focusIfPresent(other);
}

// T-291: the next chunk older than everything fetched so far, appended to
// the pager's window.
async function loadOlderLog(slot) {
  const oldest = logEntriesNewestFirst[logEntriesNewestFirst.length - 1];
  if (!oldest || typeof oldest.seq !== "number") {
    logHasOlder = false;
    renderLogPage(slot);
    return;
  }
  const params = currentLogQuery();
  params.set("before_seq", String(oldest.seq));
  try {
    const data = await getLog(params);
    logEntriesNewestFirst = logEntriesNewestFirst.concat([...data.entries].reverse());
    logHasOlder = Boolean(data.truncated) && data.entries.length > 0;
    logPage += 1;
    renderPagedLog(slot);
  } catch (err) {
    renderLogError(err);
  }
}

function renderLogError(err) {
  logResults.textContent = "";
  currentLogList = null;
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  logResults.appendChild(panel);
}

async function refreshLog(mode) {
  // A user action (filter, search, "Оновити", clear) starts from the newest page.
  if (mode !== BACKGROUND) {
    logPage = 0;
  }
  const again = () => refreshLog(BACKGROUND);
  try {
    const data = await getLog(currentLogQuery());
    paint(logBody, mode, () => renderLog(data), again);
  } catch (err) {
    paint(logBody, mode, () => renderLogError(err), again);
  }
}

// Order matters: buildLogFilterRow() must run first - refreshLog() calls
// currentLogQuery(), which reads #log-search/#log-decision/#log-voter, and
// those elements don't exist until buildLogFilterRow() creates them (see its
// own comment above for the null-deref this fixed). T-151 Батч 5.2:
// buildLogFilterRow() moved into renderTranslatedCards() (its cardHeading()
// reads t("fieldHelp.logFilters")) - refreshLog() moved there too, right
// after it, so this order requirement survives the move intact.

// T-72/T-73: the voter (provider) list editor. Same isolation reasoning as
// the overrides/geoip sections - #providers-body is its own DOM subtree with
// its own fetch/render cycle, not on the 2s status poll, so the free-text
// inputs in the "add custom provider" sub-form aren't wiped mid-typing.
// Fetches once on load, then re-renders straight from each mutating route's
// echoed ProvidersResponse (add/remove/set-enabled) - the same
// render-the-POST-response, never re-GET pattern the geoip card uses, so a
// failed disk save shows up as persisted:false instead of being hidden by a
// fresh GET's always-true value.

// Const -> function, same reasoning as databaseSourceLabel()/decisionLabel()
// above (Батч 5.4): resolved from t() at call time, not frozen at parse
// time before the dictionary is ready.
function providerCategoryLabel(category) {
  switch (category) {
    case "SECURITY":
      return t("providers.category.security");
    case "ADS_TRACKERS":
      return t("providers.category.adsTrackers");
    case "ADULT_CONTENT":
      return t("providers.category.adultContent");
    default:
      return category;
  }
}
const PROVIDER_CATEGORY_ORDER = ["SECURITY", "ADS_TRACKERS", "ADULT_CONTENT"];
function blockSignatureLabel(signature) {
  switch (signature) {
    case "NULL_IP":
      return t("providers.signature.nullIp");
    case "NXDOMAIN_VS_BASELINE":
      return t("providers.signature.nxdomainVsBaseline");
    case "NULL_IP_OR_NXDOMAIN":
      return t("providers.signature.nullIpOrNxdomain");
    default:
      return signature;
  }
}

async function getProviders() {
  const response = await adminFetch("/admin/providers");
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function setProviderEnabled(id, enabled) {
  const response = await adminFetch("/admin/providers/set-enabled", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id, enabled }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function addProvider(spec) {
  const response = await adminFetch("/admin/providers/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(spec),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

async function removeProvider(id) {
  const response = await adminFetch("/admin/providers/remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// Rebuilds #log-voter's options from the live provider list - every built-in
// preset plus any active custom entry, keyed by id. Runs on every
// renderProviders() (add/remove/toggle). Preserves the current selection;
// if it named an entry that no longer exists the browser drops it back to
// "" (all voters), which is also what the backend's ?voter= validation
// would 400 anyway.
function syncLogVoterOptions(data) {
  const select = document.getElementById("log-voter");
  if (!select) {
    return;
  }
  const previous = select.value;
  select.textContent = "";
  const all = document.createElement("option");
  all.value = "";
  all.textContent = t("log.allVotersOption");
  select.appendChild(all);

  const seen = new Set();
  const pairs = [];
  data.available_presets.concat(data.active).forEach((entry) => {
    if (!seen.has(entry.id)) {
      seen.add(entry.id);
      pairs.push([entry.id, entry.display_name]);
    }
  });
  providerNames.clear();
  pairs.forEach(([value, text]) => {
    providerNames.set(value, text);
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = text;
    select.appendChild(opt);
  });
  // Only restore the prior selection if it still names a real option -
  // assigning a missing value sets selectedIndex to -1, which renders the
  // dropdown blank (currentLogQuery() would still read "", so the filter is
  // correct, but it looks broken).
  const stillPresent = Array.from(select.options).some((opt) => opt.value === previous);
  select.value = stillPresent ? previous : "";
}

// Built via DOM methods only (createElement / textContent) - a custom
// entry's display_name is operator-supplied and reaches the DOM here;
// admin_ui.rs's own module doc flags that this page's CSP does not restrain
// innerHTML, so every renderer that shows user text constructs nodes
// instead of interpolating strings (same discipline as overrideListItem).
function providerRow(entry) {
  const li = document.createElement("li");
  li.className = "override-item";

  const label = document.createElement("span");
  label.textContent = entry.display_name;
  li.appendChild(label);

  const sig = document.createElement("span");
  sig.className = "log-item-badge";
  sig.title = t("providers.signatureTitle");
  sig.textContent = blockSignatureLabel(entry.block_signature);
  li.appendChild(sig);

  if (!entry.is_builtin) {
    const custom = document.createElement("span");
    custom.className = "log-item-badge";
    custom.textContent = t("providers.customBadge");
    li.appendChild(custom);
  }

  const sw = document.createElement("label");
  sw.className = "switch";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.name = `provider-${entry.id}`;
  cb.setAttribute("aria-label", entry.display_name);
  cb.checked = entry.enabled;
  cb.addEventListener("change", () =>
    providerAction(() => setProviderEnabled(entry.id, cb.checked), "providers.changeFailedTemplate"),
  );
  const track = document.createElement("span");
  track.className = "track";
  const thumb = document.createElement("span");
  thumb.className = "thumb";
  sw.appendChild(cb);
  sw.appendChild(track);
  sw.appendChild(thumb);
  li.appendChild(sw);

  if (!entry.is_builtin) {
    let armed = false;
    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "override-remove";
    removeBtn.textContent = t("common.delete");
    removeBtn.addEventListener("click", async () => {
      if (!armed) {
        armed = true;
        removeBtn.textContent = t("providers.confirmRemoveButton");
        return;
      }
      armed = false;
      await providerAction(() => removeProvider(entry.id), "providers.changeFailedTemplate");
    });
    disarmOnLeave(removeBtn, () => {
      armed = false;
      removeBtn.textContent = t("common.delete");
    });
    li.appendChild(removeBtn);
  }

  return li;
}

// Батч 5.4: pluralUk() (hand-rolled Ukrainian-only one/few/many logic) is
// gone - the fan-out privacy line (renderFilterControls, below) now uses
// tPlural()/Intl.PluralRules like the rest of the site.

// Built exactly once and re-appended (not rebuilt) on every renderProviders()
// - a toggle/add/remove elsewhere in the card must not wipe a half-typed
// custom endpoint URL + token out of these five fields. Same reasoning and
// pattern as buildLogFilterRow()'s once-built filter chrome above; the
// weaker "accept the wipe" trade logItem() makes for the single overrides
// input doesn't carry to a five-field form sitting right below the toggles.
let customFormNode = null;
let customFormRefs = null;

function customProviderForm() {
  if (customFormNode) {
    return customFormNode;
  }
  const wrap = document.createElement("div");

  const heading = document.createElement("h3");
  heading.textContent = t("providers.customFormHeading");
  wrap.appendChild(heading);

  const row = document.createElement("div");
  row.className = "override-add-row";

  const idInput = document.createElement("input");
  idInput.type = "text";
  idInput.id = "custom-provider-id";
  idInput.name = "custom-provider-id";
  idInput.placeholder = t("providers.idPlaceholder");
  idInput.setAttribute("aria-label", t("providers.idPlaceholder"));
  idInput.maxLength = 64;

  const urlInput = document.createElement("input");
  urlInput.type = "text";
  urlInput.id = "custom-provider-url";
  urlInput.name = "custom-provider-url";
  // Not translated: a literal example URL, not prose.
  urlInput.placeholder = "https://xxxx.dns.nextdns.io/dns-query";
  urlInput.setAttribute("aria-label", t("providers.urlAriaLabel"));

  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.id = "custom-provider-name";
  nameInput.name = "custom-provider-name";
  nameInput.placeholder = t("providers.displayNamePlaceholder");
  nameInput.setAttribute("aria-label", t("providers.displayNamePlaceholder"));

  const catSelect = document.createElement("select");
  catSelect.id = "custom-provider-category";
  catSelect.name = "custom-provider-category";
  catSelect.setAttribute("aria-label", t("providers.categoryAriaLabel"));
  PROVIDER_CATEGORY_ORDER.forEach((cat) => {
    const opt = document.createElement("option");
    opt.value = cat;
    opt.textContent = providerCategoryLabel(cat);
    catSelect.appendChild(opt);
  });

  const sigSelect = document.createElement("select");
  sigSelect.id = "custom-provider-signature";
  sigSelect.name = "custom-provider-signature";
  sigSelect.setAttribute("aria-label", t("providers.signatureTitle"));
  // NULL_IP_OR_NXDOMAIN first: the permissive default for an endpoint whose
  // block behaviour hasn't been live-verified - matches resolve_providers'
  // own default on the backend.
  ["NULL_IP_OR_NXDOMAIN", "NULL_IP", "NXDOMAIN_VS_BASELINE"].forEach((sigValue) => {
    const opt = document.createElement("option");
    opt.value = sigValue;
    opt.textContent = blockSignatureLabel(sigValue);
    sigSelect.appendChild(opt);
  });

  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.textContent = t("overrides.addButton");

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");

  addBtn.addEventListener("click", async () => {
    const id = idInput.value.trim();
    const url = urlInput.value.trim();
    const displayName = nameInput.value.trim();
    errorLine.textContent = "";
    // Client-side mirror of the backend's is_valid_provider_id /
    // validate_provider_url checks - belt and suspenders, the server still
    // rejects independently and stays payload-free.
    if (!/^[a-z0-9-]{1,64}$/.test(id)) {
      errorLine.textContent = t("providers.idValidationError");
      return;
    }
    if (!/^https:\/\//i.test(url)) {
      errorLine.textContent = t("providers.urlValidationError");
      return;
    }
    if (!displayName) {
      errorLine.textContent = t("providers.displayNameRequiredError");
      return;
    }
    try {
      const data = await addProvider({
        id,
        url,
        display_name: displayName,
        category: catSelect.value,
        block_signature: sigSelect.value,
      });
      providersActionError = null;
      renderProviders(data);
    } catch (err) {
      errorLine.textContent = t("providers.addFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });

  row.appendChild(idInput);
  row.appendChild(urlInput);
  row.appendChild(nameInput);
  row.appendChild(catSelect);
  row.appendChild(sigSelect);
  row.appendChild(addBtn);
  wrap.appendChild(row);
  wrap.appendChild(errorLine);
  customFormNode = wrap;
  customFormRefs = { heading, idInput, urlInput, nameInput, catSelect, sigSelect, addBtn };
  return wrap;
}

// T-240: customProviderForm() caches its whole DOM node so toggling/adding/
// removing a different provider never wipes an in-progress, unsubmitted
// custom-provider entry (T-47) - but that same cache means a live
// setLocale() never revisits its text. Retranslate the fields in place
// instead of rebuilding them - never touches .value, so an in-progress edit
// survives a locale switch the same way it survives every other
// providers-card re-render. No-op before the form has been built once
// (customFormRefs still null) - the first render already uses the current
// locale's t().
function retranslateCustomProviderForm() {
  if (!customFormRefs) {
    return;
  }
  const { heading, idInput, urlInput, nameInput, catSelect, sigSelect, addBtn } = customFormRefs;
  heading.textContent = t("providers.customFormHeading");
  idInput.placeholder = t("providers.idPlaceholder");
  idInput.setAttribute("aria-label", t("providers.idPlaceholder"));
  nameInput.placeholder = t("providers.displayNamePlaceholder");
  nameInput.setAttribute("aria-label", t("providers.displayNamePlaceholder"));
  urlInput.setAttribute("aria-label", t("providers.urlAriaLabel"));
  catSelect.setAttribute("aria-label", t("providers.categoryAriaLabel"));
  Array.from(catSelect.options).forEach((opt) => {
    opt.textContent = providerCategoryLabel(opt.value);
  });
  sigSelect.setAttribute("aria-label", t("providers.signatureTitle"));
  Array.from(sigSelect.options).forEach((opt) => {
    opt.textContent = blockSignatureLabel(opt.value);
  });
  addBtn.textContent = t("overrides.addButton");
}

function renderProviders(data) {
  keepFocus(() => buildProviders(data));
}

function buildProviders(data) {
  lastProvidersData = data;
  providersBody.textContent = "";

  providersBody.appendChild(cardHeading(t("providers.heading"), "providers"));

  const actionError = document.createElement("div");
  actionError.className = "override-error";
  actionError.setAttribute("role", "status");
  actionError.textContent = providersActionError ? providersActionError() : "";
  providersBody.appendChild(actionError);

  // T-176: this same ProvidersResponse also drives the basic-view master +
  // category toggles, the fan-out privacy line and the pass-through warning
  // (which moved up into the basic view - CLAUDE.md "not buried" / SPEC.md
  // §8.1). One fetch, both views stay in sync.
  renderFilterControls(data);

  // Same "silent data loss" concern as #overrides-body / #geoip-body (T-47).
  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    providersBody.appendChild(notPersisted);
  }

  PROVIDER_CATEGORY_ORDER.forEach((cat) => {
    const inCategory = data.active.filter((entry) => entry.category === cat);
    if (inCategory.length === 0) {
      return;
    }
    const catHeading = document.createElement("h3");
    catHeading.textContent = providerCategoryLabel(cat);
    providersBody.appendChild(catHeading);
    const list = document.createElement("ul");
    list.className = "override-list";
    inCategory.forEach((entry) => list.appendChild(providerRow(entry)));
    providersBody.appendChild(list);
  });

  const activeIds = new Set(data.active.map((entry) => entry.id));
  const addable = data.available_presets.filter((preset) => !activeIds.has(preset.id));
  if (addable.length > 0) {
    const addHeading = document.createElement("h3");
    addHeading.textContent = t("providers.addPresetHeading");
    providersBody.appendChild(addHeading);
    const list = document.createElement("ul");
    list.className = "override-list";
    addable.forEach((preset) => {
      const li = document.createElement("li");
      li.className = "override-item";
      const label = document.createElement("span");
      label.textContent = preset.display_name;
      li.appendChild(label);
      const catBadge = document.createElement("span");
      catBadge.className = "log-item-badge";
      catBadge.textContent = providerCategoryLabel(preset.category);
      li.appendChild(catBadge);
      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.className = "override-remove";
      addBtn.textContent = t("overrides.addButton");
      addBtn.addEventListener("click", () =>
        providerAction(() => addProvider({ id: preset.id }), "providers.addFailedTemplate"),
      );
      li.appendChild(addBtn);
      list.appendChild(li);
    });
    providersBody.appendChild(list);
  }

  providersBody.appendChild(customProviderForm());

  syncLogVoterOptions(data);
}

function renderProvidersError(err) {
  const message = t("error.generic", {
    message: errorMessage(err),
  });
  providersBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("providers.heading");
  providersBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = message;
  providersBody.appendChild(panel);
  // T-176: the basic-view toggles ride on this same fetch - if it failed,
  // don't leave stale switches sitting there implying a known state.
  filterControlsBody.textContent = "";
  const basicPanel = document.createElement("div");
  basicPanel.className = "error-panel";
  basicPanel.setAttribute("role", "alert");
  basicPanel.textContent = message;
  filterControlsBody.appendChild(basicPanel);
}

// T-250: a failed provider/category POST must not swap both cards for the
// panel above - that left the basic view without its toggles for the whole
// ~30-40 s service respawn window. The cards go back to the last answer the
// server gave (no event follows a failed POST to do it) and say what failed;
// the message is a thunk so a locale switch re-translates it, and it outlives
// the background re-render a 5xx triggers until the next successful action.
// The panel stays for a card that has never had data.
let lastProvidersData = null;
let providersActionError = null;
let filterControlsActionError = null;

function renderProvidersKeepingControls(err) {
  if (lastProvidersData) {
    renderProviders(lastProvidersData);
  } else {
    renderProvidersError(err);
  }
}

async function providerAction(post, failedKey) {
  try {
    const data = await post();
    providersActionError = null;
    renderProviders(data);
  } catch (err) {
    const message = errorMessage(err);
    providersActionError = () => t(failedKey, { message });
    renderProvidersKeepingControls(err);
  }
}

async function refetchProvidersKeepingControls() {
  try {
    renderProviders(await getProviders());
  } catch (err) {
    renderProvidersKeepingControls(err);
  }
}

async function refreshProviders(mode) {
  const again = () => refreshProviders(BACKGROUND);
  try {
    const data = await getProviders();
    paint(providersBody, mode, () => renderProviders(data), again);
  } catch (err) {
    paint(providersBody, mode, () => renderProvidersError(err), again);
  }
}

// T-151 Батч 5.2: kicked off from renderTranslatedCards() - see the comment
// by refreshOverrides() above.

// ===================================================================
// T-176: basic-view filter controls (master + category toggles) and the
// browser-setup card. The toggles ride on the same GET /admin/providers
// fetch as #providers-body (renderProviders calls renderFilterControls),
// so a click never races the 2s status poll - same isolation reasoning as
// every other card that owns its own cycle.
// ===================================================================

// name/sub resolved through t() at call time (Батч 5.4) - `key` stays the
// wire identifier CATEGORY_STATE_FROM/flipCategory match against.
const CATEGORY_META = [
  { key: "SECURITY", nameKey: "filterControls.category.security.name", subKey: "filterControls.category.security.sub" },
  { key: "ADS_TRACKERS", nameKey: "filterControls.category.adsTrackers.name", subKey: "filterControls.category.adsTrackers.sub" },
  { key: "ADULT_CONTENT", nameKey: "filterControls.category.adultContent.name", subKey: "filterControls.category.adultContent.sub" },
];

async function setCategoryEnabled(category, enabled) {
  const response = await adminFetch("/admin/providers/set-category-enabled", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ category, enabled }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// "on" | "off" | "partial" for one category. T-204: the fold moved to the
// server (admin.rs::category_filter_views); this reads `data.category_states`
// (CategoryToggleState, SCREAMING_SNAKE) and lowercases it for the render
// helpers below. A category the server didn't list ⇒ "off".
function categoryStateFrom(data, key) {
  const row = (data.category_states || []).find((entry) => entry.category === key);
  return row ? row.state.toLowerCase() : "off";
}

// Built via DOM methods, no user text - but kept construction-style for
// consistency with the rest of this file (admin_ui.rs's module doc). A
// "partial" state is a non-interactive visual whose click/Enter turns the
// whole category on; "on"/"off" is a real checkbox.
function toggleControl(checked, partial, onFlip, ariaLabel, name) {
  if (partial) {
    const span = document.createElement("span");
    span.className = "switch is-partial";
    // role="checkbox" (not "switch") - only checkbox accepts aria-checked="mixed".
    span.setAttribute("role", "checkbox");
    span.setAttribute("aria-checked", "mixed");
    span.setAttribute("aria-label", ariaLabel);
    span.tabIndex = 0;
    const track = document.createElement("span");
    track.className = "track";
    const thumb = document.createElement("span");
    thumb.className = "thumb";
    span.appendChild(track);
    span.appendChild(thumb);
    const activate = () => onFlip(true);
    span.addEventListener("click", activate);
    span.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activate();
      }
    });
    return span;
  }
  const label = document.createElement("label");
  label.className = "switch";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.name = name;
  cb.checked = checked;
  cb.setAttribute("aria-label", ariaLabel);
  cb.addEventListener("change", () => onFlip(cb.checked));
  const track = document.createElement("span");
  track.className = "track";
  const thumb = document.createElement("span");
  thumb.className = "thumb";
  label.appendChild(cb);
  label.appendChild(track);
  label.appendChild(thumb);
  return label;
}

function toggleRow(name, sub, control, isMaster) {
  const row = document.createElement("div");
  row.className = isMaster ? "toggle-row is-master" : "toggle-row";
  const meta = document.createElement("div");
  meta.className = "toggle-meta";
  const nameEl = document.createElement("div");
  nameEl.className = "toggle-name";
  nameEl.textContent = name;
  const subEl = document.createElement("div");
  subEl.className = "toggle-sub";
  subEl.textContent = sub;
  meta.appendChild(nameEl);
  meta.appendChild(subEl);
  row.appendChild(meta);
  row.appendChild(control);
  return row;
}

async function flipCategory(category, enabled) {
  try {
    const data = await setCategoryEnabled(category, enabled);
    filterControlsActionError = null;
    renderProviders(data);
  } catch (err) {
    const message = errorMessage(err);
    filterControlsActionError = () =>
      t("filterControls.categoryFlipFailedTemplate", { message });
    await refetchProvidersKeepingControls();
  }
}

// The master switch flips every allowed category to the same target.
// Sequential (not Promise.all): each POST rewrites resolver_config.toml under
// persist_lock, and a partial failure must be reported, not swallowed.
//
// T-204: `targets` is `status.master_switch_targets` - the categories with a
// configured voter, computed server-side (admin.rs::master_switch_targets).
// The guard that keeps the master switch from opting a user into adult
// filtering with a preset they never chose (T-170 / DECISIONS.md 2026-09-06)
// now lives there, Rust-tested, instead of being re-derived here.
async function flipAllCategories(enabled, targets) {
  const failed = [];
  for (const key of targets || []) {
    try {
      await setCategoryEnabled(key, enabled);
    } catch (_err) {
      const meta = CATEGORY_META.find((cat) => cat.key === key);
      failed.push(meta ? () => t(meta.nameKey) : () => key);
    }
  }
  filterControlsActionError =
    failed.length > 0
      ? () =>
          t("filterControls.categoriesFailedTemplate", {
            list: failed.map((name) => name()).join(", "),
          })
      : null;
  await refetchProvidersKeepingControls();
}

function renderFilterControls(data) {
  keepFocus(() => buildFilterControls(data));
}

function buildFilterControls(data) {
  filterControlsBody.textContent = "";
  // UX-2 (WCAG 1.3.1): the one card without a visible heading still gets
  // one in the outline.
  const outlineHeading = document.createElement("h2");
  outlineHeading.className = "visually-hidden";
  outlineHeading.textContent = t("filterControls.masterToggleLabel");
  filterControlsBody.appendChild(outlineHeading);
  const providers = data.active || [];
  const anyOn = providers.some((entry) => entry.enabled);

  // UX-3: switching everything off is the one toggle that removes all
  // protection, so it asks first - per event, like the tray's pause.
  const masterOff = document.createElement("div");
  masterOff.hidden = true;
  masterOff.dataset.pending = "";
  const masterOffNotice = document.createElement("div");
  masterOffNotice.className = "notice warn";
  masterOffNotice.textContent = tEdition("filterControls.masterOffConfirm");
  masterOff.appendChild(masterOffNotice);
  const masterOffRow = document.createElement("div");
  masterOffRow.className = "rf-confirm-row";
  const masterOffCancel = document.createElement("button");
  masterOffCancel.type = "button";
  masterOffCancel.textContent = t("common.cancel");
  const masterOffGo = document.createElement("button");
  masterOffGo.type = "button";
  masterOffGo.className = "rf-confirm";
  masterOffGo.textContent = t("filterControls.masterOffButton");
  masterOffRow.appendChild(masterOffCancel);
  masterOffRow.appendChild(masterOffGo);
  masterOff.appendChild(masterOffRow);

  const masterToggle = toggleControl(
    anyOn,
    false,
    (want) => {
      if (want) {
        flipAllCategories(true, data.master_switch_targets);
        return;
      }
      masterInput().checked = true;
      masterOff.hidden = false;
      announceConfirm(masterOffNotice);
    },
    t("filterControls.masterToggleLabel"),
    "filter-master",
  );
  const masterInput = () => masterToggle.querySelector('input[type="checkbox"]');
  const cancelMasterOff = () => {
    masterOff.hidden = true;
    focusIfPresent(masterInput());
  };
  masterOffCancel.addEventListener("click", cancelMasterOff);
  masterOff.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      cancelMasterOff();
    }
  });
  masterOffGo.addEventListener("click", () => {
    masterOff.hidden = true;
    focusIfPresent(masterInput());
    flipAllCategories(false, data.master_switch_targets);
  });
  // Same as every other two-step confirm: leaving it disarms it.
  masterOff.addEventListener("focusout", (event) => {
    if (!masterOff.hidden && !masterOff.contains(event.relatedTarget)) {
      masterOff.hidden = true;
    }
  });
  filterControlsBody.appendChild(
    toggleRow(
      t("filterControls.masterToggleLabel"),
      t("filterControls.masterToggleSub"),
      masterToggle,
      true,
    ),
  );
  filterControlsBody.appendChild(masterOff);

  CATEGORY_META.forEach((cat) => {
    const state = categoryStateFrom(data, cat.key);
    const name = t(cat.nameKey);
    const baseSub = t(cat.subKey);
    const sub =
      state === "partial"
        ? `${baseSub}${t("filterControls.partialSuffix")}`
        : baseSub;
    filterControlsBody.appendChild(
      toggleRow(
        name,
        sub,
        toggleControl(
          state === "on",
          state === "partial",
          (want) => flipCategory(cat.key, want),
          name,
          `category-${cat.key}`,
        ),
        false,
      ),
    );
  });

  // T-72/T-73 closing review: the all-disabled pass-through is a legitimate
  // user choice, but it must be shown - and in the BASIC view (T-176), since
  // that is exactly when the user is least likely to open "Розширені".
  if (!data.filtering_active) {
    const off = document.createElement("div");
    off.className = "notice warn";
    off.textContent = t("filterControls.noFilterActiveWarning");
    filterControlsBody.appendChild(off);
  }

  // Same "silent data loss" concern as every other card (T-47) - a category
  // toggle that live-applied but failed to persist must be visible here too.
  if (!data.persisted) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    filterControlsBody.appendChild(notPersisted);
  }

  // SPEC.md / CLAUDE.md: the fan-out privacy tradeoff must stay user-visible,
  // not buried - so it lives in the basic view now, not the providers card.
  // Батч 5.4: pluralUk() (hand-rolled Ukrainian-only one/few/many logic)
  // replaced by two tPlural() calls, each producing a full "verb + count +
  // noun" clause per its own count (mirrors the original code's own
  // agreement-by-object-count shape, not a new one) - composed into the
  // outer sentence via filterControls.fanoutSummary's two vars, one {n}
  // slot per plural key (GLOSSARY.md's Батч 5.4 rule).
  const parties = data.third_party_count;
  const voterCount = parties - 1;
  const fanout = document.createElement("p");
  fanout.className = "fanout-note";
  fanout.textContent = t("filterControls.fanoutSummary", {
    partiesClause: tPlural("filterControls.fanoutPartiesClause", parties),
    checksClause: tPlural("filterControls.fanoutChecksClause", voterCount),
  });
  filterControlsBody.appendChild(fanout);

  const errLine = document.createElement("div");
  errLine.className = "override-error";
  errLine.setAttribute("role", "status");
  errLine.id = "filter-controls-error";
  errLine.textContent = filterControlsActionError ? filterControlsActionError() : "";
  filterControlsBody.appendChild(errLine);
}

// --- browser DoH setup / onboarding (#browser-setup-body) ---
// Wired once at load: the buttons, and the first-visit auto-open of the
// steps, must not be re-run by the 2s status poll. The #doh-url value is
// refreshed from status.port on every render() call (harmless - readonly).

const BROWSER_SETUP_SEEN_KEY = "dnsqb-browser-setup-seen";

function syncDohUrl(status) {
  const field = document.getElementById("doh-url");
  if (field && status && status.port) {
    field.value = `https://127.0.0.1:${status.port}/dns-query`;
  }
}

// T-189: wire one "copy this string to the clipboard" button. `getText`
// returns the current string (the DoH URL is refreshed by the status poll,
// the browser settings-URL is set by the detector below). Feedback goes to
// the shared #browser-setup-result line.
function wireCopyButton(button, getText) {
  const result = document.getElementById("browser-setup-result");
  if (!button) {
    return;
  }
  button.addEventListener("click", async () => {
    const text = getText();
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        throw new Error("no clipboard API");
      }
      if (result) {
        result.textContent = t("browserSetup.copied");
        setTimeout(() => {
          if (result) {
            result.textContent = "";
          }
        }, 2000);
      }
    } catch (_err) {
      if (result) {
        result.textContent = t("browserSetup.copyManuallyTemplate", { text });
      }
    }
  });
}

// T-189: browser family from the UA string of the browser rendering THIS page
// - which is exactly the one the user needs to configure (better than the
// registry default: /admin/ui may have opened in a non-default browser).
function detectBrowserFamily() {
  const ua = navigator.userAgent;
  if (/Firefox\//.test(ua)) return "firefox";
  if (/Edg\//.test(ua)) return "edge";
  if (/OPR\//.test(ua)) return "opera";
  if (/Chrome\//.test(ua)) return "chrome";
  return "other";
}

// T-260: one static step block per browser (index.html), so each one names
// that browser's own settings page and labels. Brand names stay untranslated.
const BROWSER_NAMES = {
  chrome: "Chrome",
  edge: "Microsoft Edge",
  brave: "Brave",
  opera: "Opera",
  vivaldi: "Vivaldi",
  firefox: "Firefox",
};
const BROWSER_FAMILIES = [...Object.keys(BROWSER_NAMES), "other"];

let currentBrowserFamily = "other";
// Set once the user picks a browser by hand: the async Brave check below must
// not overwrite that choice when it resolves later.
let browserFamilyPinned = false;

// Re-run after every dictionary (re)load (applyStaticTranslations()), like the
// toggle label: the sentence is translated, the browser name is not.
function syncBrowserFamilyLabel() {
  const label = document.getElementById("browser-detected");
  if (label) {
    label.textContent =
      currentBrowserFamily === "other"
        ? t("browserSetup.forOtherBrowser")
        : t("browserSetup.forBrowserTemplate", { browser: BROWSER_NAMES[currentBrowserFamily] });
  }
}

// T-189: unhide the one static step block for `family`, hide the rest.
// Synchronous - so a block is visible at every point. T-258: the verify
// paragraph follows the family too (Firefox's block page differs).
function applyBrowserFamily(family) {
  currentBrowserFamily = BROWSER_FAMILIES.includes(family) ? family : "other";
  BROWSER_FAMILIES.forEach((f) => {
    const block = document.getElementById(`browser-steps-${f}`);
    if (block) block.hidden = f !== currentBrowserFamily;
  });
  const isFirefox = currentBrowserFamily === "firefox";
  const verifyChromium = document.getElementById("browser-verify-chromium");
  const verifyFirefox = document.getElementById("browser-verify-firefox");
  if (verifyChromium) verifyChromium.hidden = isFirefox;
  if (verifyFirefox) verifyFirefox.hidden = !isFirefox;
  document.querySelectorAll("[data-browser]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.browser === currentBrowserFamily));
  });
  syncBrowserFamilyLabel();
}

function pickBrowserFamily(family) {
  browserFamilyPinned = true;
  applyBrowserFamily(family);
}

// Apply the UA-detected family synchronously first (so the first-visit
// auto-open never shows an opened container with every block hidden), then
// refine to Brave, which reports as Chrome in the UA and can only be told
// apart via an async call.
async function revealBrowserSteps() {
  const family = detectBrowserFamily();
  applyBrowserFamily(family);
  if (
    family === "chrome" &&
    navigator.brave &&
    typeof navigator.brave.isBrave === "function"
  ) {
    try {
      if ((await navigator.brave.isBrave()) && !browserFamilyPinned) {
        applyBrowserFamily("brave");
      }
    } catch (_err) {
      /* stay on "chrome" */
    }
  }
}

// The toggle's label depends on whether the steps are open, so it can't be a
// plain data-i18n node - applyStaticTranslations() calls this after every
// dictionary (re)load, and the click handler below on every flip.
function syncBrowserSetupToggleLabel() {
  const steps = document.getElementById("browser-setup-steps");
  const toggle = document.getElementById("browser-setup-toggle");
  if (steps && toggle) {
    toggle.textContent = steps.hidden
      ? t("browserSetup.showSteps")
      : t("browserSetup.hideSteps");
  }
}

function initBrowserSetup() {
  const steps = document.getElementById("browser-setup-steps");
  const toggle = document.getElementById("browser-setup-toggle");
  const field = document.getElementById("doh-url");

  const unfold = document.getElementById("browser-setup-unfold");
  if (unfold) {
    unfold.addEventListener("click", () => {
      const content = document.getElementById("browser-setup-content");
      browserSetupUserFolded = !(content && content.hidden);
      syncBrowserSetupFold();
    });
  }

  if (toggle && steps) {
    toggle.addEventListener("click", () => {
      steps.hidden = !steps.hidden;
      toggle.setAttribute("aria-expanded", String(!steps.hidden));
      syncBrowserSetupToggleLabel();
    });
  }

  wireCopyButton(document.getElementById("doh-url-copy"), () =>
    field ? field.value : "",
  );
  Object.keys(BROWSER_NAMES).forEach((family) => {
    const url = document.getElementById(`settings-url-${family}`);
    wireCopyButton(document.getElementById(`settings-copy-${family}`), () =>
      url ? url.textContent : "",
    );
  });
  document.querySelectorAll("[data-browser]").forEach((button) => {
    button.addEventListener("click", () => pickBrowserFamily(button.dataset.browser));
  });
  revealBrowserSteps();

  // First visit: open the steps so a new user is walked through setup. The
  // flag is per-viewer convenience only (localStorage), never anything the
  // service needs back - and every read/write is guarded (private windows,
  // blocked site data).
  let seen = false;
  try {
    seen = localStorage.getItem(BROWSER_SETUP_SEEN_KEY) === "1";
  } catch (_err) {
    seen = false;
  }
  if (!seen && steps && toggle) {
    steps.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    try {
      localStorage.setItem(BROWSER_SETUP_SEEN_KEY, "1");
    } catch (_err) {
      /* best-effort: the steps just stay open again next visit */
    }
  }
}

initBrowserSetup();

// T-70 / хвиля 14 (T-268): "Повністю видалити" - the same action as the tray
// menu item. The route removes nothing itself; it asks the running tray, which
// shows its own native confirm and then stops the app, clears the cert and
// secrets, wipes app-data and opens Windows Settings. No fetch/render cycle,
// no poll - only the one-shot answer of the last click. Two-step confirm,
// same established convention as #log-body's "Очистити лог" above.

async function requestRemoveAll() {
  const response = await adminFetch("/admin/request-remove-all", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// The last answer as a thunk, so a live locale switch repaints it in the new
// language (same reason as the wave-8 card errors).
let removeAllResultRender = null;

function renderRemoveAllResult(result) {
  removeAllResultRender = () => {
    const box = document.getElementById("uninstall-local-state-result");
    box.textContent = "";
    const panel = document.createElement("p");
    const requested = result.outcome === "REQUESTED";
    panel.className = requested ? "notice ok" : "notice warn";
    panel.textContent = requested
      ? t("danger.requested")
      : t("danger.trayNotRunning");
    box.appendChild(panel);
  };
  removeAllResultRender();
}

function renderRemoveAllError(err) {
  removeAllResultRender = () => {
    const box = document.getElementById("uninstall-local-state-result");
    box.textContent = "";
    const panel = document.createElement("p");
    panel.className = "error-panel";
    panel.setAttribute("role", "alert");
    panel.textContent = t("error.generic", {
      message: errorMessage(err),
    });
    box.appendChild(panel);
  };
  removeAllResultRender();
}

const uninstallBtn = document.getElementById("uninstall-local-state-btn");
document.getElementById("uninstall-jump").addEventListener("click", () => {
  document.getElementById("advanced-settings").open = true;
  document.getElementById("danger-zone-body").scrollIntoView({ block: "start" });
  uninstallBtn.focus({ preventScroll: true });
});
let confirmingUninstall = false;
// Not a plain data-i18n node: the label must follow confirmingUninstall, or a
// live locale switch while it is armed would repaint the default label while
// the next click still deletes everything.
function syncUninstallButtonLabel() {
  uninstallBtn.textContent = confirmingUninstall
    ? t("danger.confirmUninstallButton")
    : t("danger.uninstallButton");
  if (removeAllResultRender) {
    removeAllResultRender();
  }
}
uninstallBtn.addEventListener("click", async () => {
  if (!confirmingUninstall) {
    confirmingUninstall = true;
    syncUninstallButtonLabel();
    return;
  }
  confirmingUninstall = false;
  try {
    renderRemoveAllResult(await requestRemoveAll());
  } catch (err) {
    renderRemoveAllError(err);
  } finally {
    // Same live-verified fix as #log-body's clearBtn - without it a
    // successful click leaves the button permanently reading "Точно
    // видалити все?" even though the action already completed.
    syncUninstallButtonLabel();
  }
});

disarmOnLeave(uninstallBtn, () => {
  if (confirmingUninstall) {
    confirmingUninstall = false;
    syncUninstallButtonLabel();
  }
});

// T-314: the self-test card (#selftest-body) - the checks of `dnsqb-service
// selftest`, run by the service itself. One click is one POST
// /admin/selftest; nothing is polled or kept across page loads. The page
// words each row by the check's stable (name, cause) pair; `detail` is the
// service's technical English line, shown untranslated. 409 (a run is going)
// and 429 (too soon after a run that queried the providers) keep the last
// result on screen under their notice. Only the short status line is a live
// region: a screen reader announces it, not all the rows on every render.
const selftestBtn = document.getElementById("selftest-run-btn");
const SELFTEST_MARK = { ok: "✓", fail: "✕", warn: "!", skip: "–", info: "i" };
let selftestRunning = false;
let selftestChecks = null;
// A thunk returning [text, className], so a locale switch rewords it.
let selftestNotice = null;

function selftestText(key, fallback) {
  const serverKey = `${key}.server`;
  if (serverEdition() && DICT[serverKey] !== undefined) {
    return t(serverKey);
  }
  return DICT[key] === undefined ? fallback : t(key);
}

function selftestRow(check) {
  const item = document.createElement("li");
  item.className = `selftest-row is-${check.result}`;
  const mark = document.createElement("span");
  mark.className = "selftest-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = SELFTEST_MARK[check.result] ?? "?";
  const verdict = document.createElement("span");
  verdict.className = "visually-hidden";
  verdict.textContent = `${selftestText(`selftest.result.${check.result}`, check.result)}: `;
  const name = document.createElement("span");
  name.className = "selftest-name";
  name.textContent = selftestText(`selftest.name.${check.name}`, check.name);
  item.append(mark, verdict, name);
  const advice = selftestText(`selftest.advice.${check.name}.${check.cause}`, "");
  if (advice) {
    const text = document.createElement("p");
    text.className = "selftest-advice";
    text.textContent = advice;
    item.appendChild(text);
  }
  if (check.detail) {
    const detail = document.createElement("code");
    detail.className = "selftest-detail";
    detail.setAttribute("translate", "no");
    detail.textContent = check.detail;
    item.appendChild(detail);
  }
  return item;
}

function selftestStatusLines() {
  const lines = [];
  if (selftestRunning) {
    lines.push([t("selftest.running"), "notice"]);
  } else if (selftestNotice) {
    lines.push(selftestNotice());
  }
  if (selftestChecks && !selftestRunning) {
    const problems = selftestChecks.some(
      (check) => check.result === "fail" || check.result === "warn",
    );
    lines.push(
      problems
        ? [t("selftest.summaryProblems"), "notice warn"]
        : [t("selftest.summaryOk"), "notice ok"],
    );
  }
  return lines;
}

function renderSelftest() {
  const status = document.getElementById("selftest-status");
  const lines = selftestStatusLines();
  // Rewritten only when the words change, so the live region announces a
  // new state, not every re-render.
  if (status.dataset.lines !== JSON.stringify(lines)) {
    status.dataset.lines = JSON.stringify(lines);
    status.textContent = "";
    for (const [text, className] of lines) {
      const line = document.createElement("p");
      line.className = className;
      line.textContent = text;
      status.appendChild(line);
    }
  }
  const list = document.getElementById("selftest-list");
  list.textContent = "";
  // The last result stays while a run goes on, dimmed, until the new one.
  list.classList.toggle("is-stale", selftestRunning);
  list.setAttribute("aria-busy", String(selftestRunning));
  for (const check of selftestChecks ?? []) {
    list.appendChild(selftestRow(check));
  }
}

function syncSelftest() {
  document.getElementById("selftest-intro").textContent = tEdition("selftest.intro");
  selftestBtn.textContent = selftestRunning
    ? t("selftest.running")
    : t("selftest.run");
  // aria-disabled, not disabled: a disabled button drops keyboard focus.
  selftestBtn.setAttribute("aria-disabled", String(selftestRunning));
  renderSelftest();
}

async function runSelftest() {
  const response = await adminFetch("/admin/selftest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (response.status === 409) {
    selftestNotice = () => [t("selftest.busy"), "notice warn"];
    return;
  }
  if (response.status === 429) {
    const header = Number.parseInt(response.headers.get("Retry-After") ?? "", 10);
    const seconds = String(Number.isFinite(header) && header > 0 ? header : 30);
    selftestNotice = () => [t("selftest.tooSoon", { seconds }), "notice warn"];
    return;
  }
  if (!response.ok) {
    throw await responseError(response);
  }
  const body = await response.json();
  selftestNotice = null;
  selftestChecks = body.checks;
}

selftestBtn.addEventListener("click", async () => {
  if (selftestRunning) {
    return;
  }
  selftestRunning = true;
  syncSelftest();
  try {
    await runSelftest();
  } catch (err) {
    selftestNotice = () => [
      t("error.generic", { message: errorMessage(err) }),
      "error-panel",
    ];
  } finally {
    selftestRunning = false;
    syncSelftest();
  }
});

// T-127/T-111: the rating-filter «bubble» zone-config card
// (#rating-filter-body). SPEC.md §5.3. Its data is a field on
// AdminStatusResponse (status.rating_filter: RatingFilterStatusView), not
// its own GET route - the card fetches /admin/status once on load and
// re-renders from the POST /admin/rating-filter response after every
// action. Deliberately NOT on the 2s poll: the zone combobox is a
// free-text input in progress, same reasoning as #overrides-body /
// #geoip-body. Built via DOM methods, not innerHTML (the CSP sets no
// Trusted Types - same house rule as the overrides/geoip editors).
// (ratingFilterBody / ratingFilterBadge are declared with the other
// element handles at the top of this file.)

// The curated availability zones ship as bare codes in
// status.rating_filter.available_lists (the T-105 distribution contract);
// the Ukrainian names are a client-side presentation concern - the server
// has no basis to localise "ua" (i18n is T-151 / Фаза 5). An unknown code
// (a future dataset the client has no label for) falls back to the code.
// Батч 5.4: the per-country names (ua/us/de/pl/gb, and the country part of
// gov-*) now come from Intl.DisplayNames via regionLabel() - the same
// mechanism Батч 5.3 gave the GeoIP/ccTLD pickers - instead of an 11-entry
// hand-translated map that would have needed 11 strings x 37 locales. Only
// the three non-country zones need dictionary keys.
function ratingFilterZoneLabel(code) {
  if (code === "global") {
    return t("rating.zone.global");
  }
  if (code === "edu") {
    return t("rating.zone.edu");
  }
  // Intl.DisplayNames.of() throws RangeError on anything but a well-formed
  // region code, and a hand-edited/stale resolver_config.toml can still carry
  // one (see displayCodes()) - an unguarded call here would take down the
  // whole card instead of falling back to the bare code like the map it
  // replaced did.
  if (/^gov-[a-z]{2}$/.test(code)) {
    return t("rating.zone.governmentTemplate", {
      country: regionLabel(code.slice("gov-".length)),
    });
  }
  if (/^[a-z]{2}$/.test(code)) {
    return regionLabel(code);
  }
  return code;
}

async function setRatingFilter(enabled, lists) {
  const response = await adminFetch("/admin/rating-filter", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled, lists }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

function ratingFilterCountByList(loaded) {
  const map = {};
  (loaded || []).forEach((entry) => {
    map[entry.list] = entry.domains;
  });
  return map;
}

// T-128: the always-visible activity indicator (#rating-filter-badge),
// rendered from status.rating_filter on every 2s poll via render(). Nothing
// is shown while the bubble is off (an empty div, no layout); "active" vs
// "enabled, lists loading" (Fork B) are the two visible states, matching the
// mockup's Артборд E and the tray tooltip suffix.
function renderRatingFilterBadge(rf) {
  ratingFilterBadge.textContent = "";
  if (!rf || !rf.enabled) {
    return;
  }
  const badge = document.createElement("span");
  badge.className = rf.active ? "rf-badge on" : "rf-badge pending";
  const dot = document.createElement("span");
  dot.className = "rf-dot";
  badge.appendChild(dot);
  badge.appendChild(
    document.createTextNode(
      rf.active ? t("rating.badge.active") : t("rating.badge.pending"),
    ),
  );
  ratingFilterBadge.appendChild(badge);
}

function renderRatingFilter(status) {
  const rf = status.rating_filter;
  ratingFilterBody.textContent = "";

  const heading = document.createElement("h2");
  heading.textContent = t("rating.heading");
  ratingFilterBody.appendChild(heading);

  // Same silent-data-loss concern as #overrides-body / #geoip-body (T-47).
  // No module flag needed here (unlike renderTimeoutConfig's
  // configPersistFailed): this card isn't re-rendered by the 2s poll, so a
  // `persisted: false` render stays on screen until the next action.
  if (status.persisted === false) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    ratingFilterBody.appendChild(notPersisted);
  }

  const card = document.createElement("div");
  card.className = "rf-card";

  const head = document.createElement("div");
  head.className = "rf-head";
  const title = document.createElement("span");
  title.className = "rf-title";
  title.textContent = t("rating.title");
  head.appendChild(title);

  const switchLabel = document.createElement("label");
  switchLabel.className = "switch rating-filter-switch";
  const switchInput = document.createElement("input");
  switchInput.type = "checkbox";
  switchInput.name = "rating-filter-enabled";
  switchInput.checked = rf.enabled;
  switchInput.setAttribute("aria-label", t("rating.heading"));
  const track = document.createElement("span");
  track.className = "track";
  const thumb = document.createElement("span");
  thumb.className = "thumb";
  switchLabel.appendChild(switchInput);
  switchLabel.appendChild(track);
  switchLabel.appendChild(thumb);
  head.appendChild(switchLabel);
  card.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "rf-desc";
  if (rf.active) {
    desc.textContent = t("rating.desc.active");
  } else if (rf.enabled) {
    desc.textContent = t("rating.desc.enabled");
  } else {
    desc.textContent = t("rating.desc.off");
  }
  card.appendChild(desc);

  // Fork B: enabled, but run_topn_updater hasn't landed a list yet - step 5
  // is inert. A distinct, un-missable warning, not a permanent banner.
  if (rf.enabled && !rf.active) {
    const forkB = document.createElement("div");
    forkB.className = "notice warn";
    forkB.textContent = t("rating.forkBWarning");
    card.appendChild(forkB);
  }

  // OFF→ON arm-confirm block, hidden until the switch is clicked on
  // (mirrors #geoip-body's add-arming: "an always-on warning is
  // functionally identical to no warning", SPEC.md §8.1).
  const confirmNotice = document.createElement("div");
  confirmNotice.className = "notice warn";
  confirmNotice.hidden = true;
  confirmNotice.textContent = t("rating.confirmNotice");
  card.appendChild(confirmNotice);

  const confirmRow = document.createElement("div");
  confirmRow.className = "rf-confirm-row";
  confirmRow.hidden = true;
  confirmRow.dataset.pending = "";
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.textContent = t("common.cancel");
  const confirmBtn = document.createElement("button");
  confirmBtn.type = "button";
  confirmBtn.className = "rf-confirm";
  confirmBtn.textContent = t("rating.confirmEnableButton");
  // T-228: enabling wakes run_topn_updater (SPEC.md §5.3 / dispatch.rs), which
  // fetches any picked zone that isn't already cached on disk - offline, that
  // fetch just fails in the background with no feedback here beyond the
  // existing "завантажується…" placeholder staying stuck forever. Block
  // before the request instead of leaving that silent.
  if (lastNetworkStatus === "OFFLINE") {
    confirmBtn.disabled = true;
    confirmBtn.title = t("rating.offlineMessage");
  }
  confirmRow.appendChild(cancelBtn);
  confirmRow.appendChild(confirmBtn);
  card.appendChild(confirmRow);

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  card.appendChild(errorLine);

  const sub = document.createElement("div");
  sub.className = "rf-sub";
  sub.textContent = t("rating.zonesHeading");
  card.appendChild(sub);

  // T-227: a suggested zone matching the machine's own system region — a
  // hint only, shown while nothing is picked yet. Never pre-picks on its
  // own (SPEC.md §8.1 "an always-on warning ≡ no warning" cuts both ways —
  // a silent pre-check the user didn't click is the same failure via a
  // different path); adding it still requires this explicit button, and the
  // usual "Зберегти зони" step still applies after that.
  const suggestionNotice = document.createElement("div");
  suggestionNotice.className = "notice rf-suggestion";
  suggestionNotice.hidden = true;
  const suggestionText = document.createElement("span");
  suggestionNotice.appendChild(suggestionText);
  const suggestionBtn = document.createElement("button");
  suggestionBtn.type = "button";
  suggestionBtn.className = "rf-suggestion-add";
  suggestionBtn.textContent = t("overrides.addButton");
  suggestionNotice.appendChild(suggestionBtn);
  card.appendChild(suggestionNotice);

  function syncSuggestion() {
    suggestionNotice.hidden = !rf.suggested_list || picked.size > 0;
    if (!suggestionNotice.hidden) {
      suggestionText.textContent = `${t("rating.suggestionTemplate", {
        zone: ratingFilterZoneLabel(rf.suggested_list),
      })} `;
    }
  }

  suggestionBtn.addEventListener("click", () => {
    toggleCode(rf.suggested_list);
  });

  // Picked codes are re-seeded from the server's normalised echo on every
  // render (this file's "no local optimistic state" rule). User edits
  // mutate this render-scoped Set; the "Зберегти зони" button appears when
  // it diverges from what the server already has.
  const savedCodes = rf.lists.slice();
  const picked = new Set(savedCodes);
  const counts = ratingFilterCountByList(rf.loaded);

  const combo = document.createElement("div");
  combo.className = "rf-combo";
  const input = document.createElement("input");
  input.type = "text";
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", "rf-zone-menu");
  input.setAttribute("aria-autocomplete", "list");
  input.name = "rating-zone";
  input.setAttribute("aria-label", t("rating.searchAriaLabel"));
  input.placeholder = t("rating.inputPlaceholder");
  const menu = document.createElement("ul");
  menu.className = "rf-menu";
  menu.id = "rf-zone-menu";
  menu.setAttribute("role", "listbox");
  menu.setAttribute("aria-multiselectable", "true");
  menu.hidden = true;
  combo.appendChild(input);
  combo.appendChild(menu);
  card.appendChild(combo);

  const pickedList = document.createElement("ul");
  pickedList.className = "rf-picked";
  card.appendChild(pickedList);

  const emptyLine = document.createElement("p");
  emptyLine.className = "rf-empty";
  emptyLine.textContent = t("rating.emptyLine");
  card.appendChild(emptyLine);

  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "rf-save";
  saveBtn.textContent = t("rating.saveZonesButton");
  saveBtn.hidden = true;
  saveBtn.dataset.pending = "";
  // T-228: same reasoning as confirmBtn above - saving a changed zone set
  // wakes the same updater for whichever picked zone isn't cached yet.
  if (lastNetworkStatus === "OFFLINE") {
    saveBtn.disabled = true;
    saveBtn.title = t("rating.offlineMessage");
  }
  card.appendChild(saveBtn);

  let activeIndex = -1;

  function pickedMatchesSaved() {
    if (picked.size !== savedCodes.length) {
      return false;
    }
    return savedCodes.every((code) => picked.has(code));
  }

  function syncSaveBtn() {
    saveBtn.hidden = pickedMatchesSaved();
  }

  function zoneMeta(code) {
    // T-122 (Батч 4.2): a gov-* list is one blanket suffix covering an
    // entire domain space, not a popularity count - showing "1 дом." would
    // read as broken (T-66 "never a fake count" discipline). `edu` keeps
    // the real count: it's a genuine curated list, not a single suffix.
    const isBlanketGovZone = code.startsWith("gov-");
    if (Object.prototype.hasOwnProperty.call(counts, code)) {
      return isBlanketGovZone
        ? { text: t("rating.zone.wholeSpace"), loading: false }
        : { text: tPlural("zoneDomainCount", counts[code]), loading: false };
    }
    if (rf.enabled) {
      return { text: t("rating.zone.loading"), loading: true };
    }
    return { text: "—", loading: false };
  }

  // Codes to display: the server's available set in its canonical order,
  // plus any already-picked code the client has no catalogue entry for.
  // Since T-127 validate_rating_filter_lists rejects a code outside
  // AVAILABLE_TOPN_LISTS, so status.rating_filter.lists is normally a
  // subset of available_lists - but a resolver_config.toml written before
  // that check can still carry one, and it must show as a removable row,
  // never a silently hidden zone ("never a fake 0/0", Три Б).
  function displayCodes() {
    const extra = [...picked].filter(
      (code) => !rf.available_lists.includes(code),
    );
    return rf.available_lists.concat(extra);
  }

  function renderPicked() {
    pickedList.textContent = "";
    const codes = displayCodes().filter((code) => picked.has(code));
    emptyLine.hidden = codes.length > 0;
    codes.forEach((code) => {
      const li = document.createElement("li");
      const nm = document.createElement("span");
      nm.className = "rf-nm";
      nm.textContent = ratingFilterZoneLabel(code);
      li.appendChild(nm);
      const meta = document.createElement("span");
      const info = zoneMeta(code);
      meta.className = info.loading ? "rf-meta loading" : "rf-meta";
      meta.textContent = info.text;
      li.appendChild(meta);
      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "rf-x";
      removeBtn.textContent = "×";
      removeBtn.setAttribute(
        "aria-label",
        t("common.removeAriaLabelTemplate", { code: ratingFilterZoneLabel(code) }),
      );
      removeBtn.addEventListener("click", () => {
        picked.delete(code);
        renderPicked();
        renderMenu();
        syncSaveBtn();
        syncSuggestion();
      });
      li.appendChild(removeBtn);
      pickedList.appendChild(li);
    });
  }

  function visibleCodes() {
    const query = input.value.trim().toLowerCase();
    return displayCodes().filter((code) => {
      if (!query) {
        return true;
      }
      return (
        code.toLowerCase().includes(query) ||
        ratingFilterZoneLabel(code).toLowerCase().includes(query)
      );
    });
  }

  function renderMenu() {
    menu.textContent = "";
    const codes = visibleCodes();
    if (activeIndex >= codes.length) {
      activeIndex = codes.length - 1;
    }
    codes.forEach((code, index) => {
      const li = document.createElement("li");
      li.className = "rf-opt";
      li.id = `rf-opt-${code}`;
      li.setAttribute("role", "option");
      const isPicked = picked.has(code);
      li.setAttribute("aria-selected", isPicked ? "true" : "false");
      if (isPicked) {
        li.classList.add("picked");
      }
      if (index === activeIndex) {
        li.classList.add("active");
      }
      const box = document.createElement("span");
      box.className = "rf-box";
      box.textContent = isPicked ? "✓" : "";
      li.appendChild(box);
      const nm = document.createElement("span");
      nm.className = "rf-nm";
      nm.textContent = ratingFilterZoneLabel(code);
      li.appendChild(nm);
      // UX-3: an unknown count shows nothing - a bare dash read as "zero".
      if (Object.prototype.hasOwnProperty.call(counts, code)) {
        const ct = document.createElement("span");
        ct.className = "rf-ct";
        ct.textContent = String(counts[code]);
        li.appendChild(ct);
      }
      // mousedown, not click: it fires before the input's blur handler
      // closes the menu.
      li.addEventListener("mousedown", (event) => {
        event.preventDefault();
        toggleCode(code);
      });
      menu.appendChild(li);
    });
    if (codes.length > 0 && activeIndex >= 0) {
      input.setAttribute(
        "aria-activedescendant",
        `rf-opt-${codes[activeIndex]}`,
      );
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  function toggleCode(code) {
    if (picked.has(code)) {
      picked.delete(code);
    } else {
      picked.add(code);
    }
    renderPicked();
    renderMenu();
    syncSaveBtn();
    syncSuggestion();
  }

  function openMenu() {
    if (!menu.hidden) {
      return;
    }
    menu.hidden = false;
    input.setAttribute("aria-expanded", "true");
    activeIndex = -1;
    renderMenu();
  }

  function closeMenu() {
    menu.hidden = true;
    input.setAttribute("aria-expanded", "false");
    activeIndex = -1;
    input.removeAttribute("aria-activedescendant");
  }

  input.addEventListener("focus", openMenu);
  input.addEventListener("input", () => {
    openMenu();
    activeIndex = -1;
    renderMenu();
  });
  input.addEventListener("blur", () => {
    // Delay so a mousedown on an option runs first.
    setTimeout(closeMenu, 120);
  });
  input.addEventListener("keydown", (event) => {
    const codes = visibleCodes();
    if (event.key === "ArrowDown") {
      event.preventDefault();
      openMenu();
      activeIndex = Math.min(activeIndex + 1, codes.length - 1);
      renderMenu();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      openMenu();
      activeIndex = Math.max(activeIndex - 1, 0);
      renderMenu();
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (!menu.hidden && activeIndex >= 0 && activeIndex < codes.length) {
        toggleCode(codes[activeIndex]);
      }
    } else if (event.key === "Escape") {
      closeMenu();
    }
  });

  function clearArm() {
    confirmNotice.hidden = true;
    confirmRow.hidden = true;
  }

  switchInput.addEventListener("change", async () => {
    errorLine.textContent = "";
    if (switchInput.checked) {
      // OFF→ON: don't POST yet - revert the visual toggle and show the
      // confirm step. The confirm submits the local picked set, so a user
      // who queued zones while off gets them applied on enable (the
      // mockup's own OFF-panel copy: "застосуються, щойно ввімкнете").
      switchInput.checked = false;
      confirmNotice.hidden = false;
      confirmRow.hidden = false;
      announceConfirm(confirmNotice);
    } else {
      try {
        renderRatingFilter(await setRatingFilter(false, [...picked]));
      } catch (err) {
        switchInput.checked = true;
        errorLine.textContent = t("rating.disableFailedTemplate", {
          message: errorMessage(err),
        });
      }
    }
  });
  cancelBtn.addEventListener("click", () => {
    clearArm();
    focusIfPresent(switchInput);
  });
  confirmBtn.addEventListener("click", async () => {
    if (lastNetworkStatus === "OFFLINE") {
      errorLine.textContent = t("rating.offlineMessage");
      return;
    }
    try {
      renderRatingFilter(await setRatingFilter(true, [...picked]));
    } catch (err) {
      errorLine.textContent = t("rating.enableFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });
  saveBtn.addEventListener("click", async () => {
    if (lastNetworkStatus === "OFFLINE") {
      errorLine.textContent = t("rating.offlineMessage");
      return;
    }
    try {
      renderRatingFilter(await setRatingFilter(rf.enabled, [...picked]));
    } catch (err) {
      errorLine.textContent = t("rating.saveFailedTemplate", {
        message: errorMessage(err),
      });
    }
  });

  renderPicked();
  syncSaveBtn();
  syncSuggestion();
  ratingFilterBody.appendChild(card);
}

function renderRatingFilterError(err) {
  ratingFilterBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("rating.heading");
  ratingFilterBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  ratingFilterBody.appendChild(panel);
}

async function refreshRatingFilter(mode) {
  const again = () => refreshRatingFilter(BACKGROUND);
  try {
    const data = await getStatus();
    paint(ratingFilterBody, mode, () => renderRatingFilter(data), again);
  } catch (err) {
    paint(ratingFilterBody, mode, () => renderRatingFilterError(err), again);
  }
}

// T-218 Фаза 7, Батч 7.4 частина 3: the public blocklist-bundles card
// (#blocklist-bundles-body). Its data is a field on AdminStatusResponse
// (status.blocklist_bundles: BlocklistBundlesStatusView, added Батч 7.4
// частина 2), not its own GET route - same shape as #rating-filter-body
// above: fetch /admin/status once on load, re-render from the
// POST /admin/blocklist-bundles response after every action. Own
// fetch/render cycle, deliberately off the 2s poll - see the doc comment
// over #blocklist-bundles-body in index.html.

// Static client-side catalogue for the 8 BLOCKLIST_SOURCES ids
// (crates/dnsqb-service/src/blocklist_download.rs) - the server has no
// basis to localise/describe these (same "distribution contract" reasoning
// as RATING_FILTER_ZONE_LABELS above). Keyed by id, not group: hagezi-nrd/
// hagezi-dga are two independently-toggleable ids that share one display
// group and are folded into a single checkbox row below.
const BLOCKLIST_SOURCE_META = {
  "hagezi-multi-pro": {
    group: "hagezi-multi-pro",
    cluster: "ads",
    name: "HaGeZi Multi PRO",
    descKey: "blocklist.source.hageziMultiPro.desc",
  },
  "adguard-dns-filter": {
    group: "adguard-dns-filter",
    cluster: "ads",
    name: "AdGuard DNS filter",
    descKey: "blocklist.source.adguardDnsFilter.desc",
  },
  "1hosts-lite": {
    group: "1hosts-lite",
    cluster: "ads",
    name: "1Hosts Lite",
    descKey: "blocklist.source.oneHostsLite.desc",
  },
  "hagezi-tif": {
    group: "hagezi-tif",
    cluster: "security",
    name: "HaGeZi Threat Intelligence Feeds",
    descKey: "blocklist.source.hageziTif.desc",
  },
  "hagezi-nrd": {
    group: "hagezi-nrd-dga",
    cluster: "security",
    name: "HaGeZi NRD / DGA",
    descKey: "blocklist.source.hageziNrdDga.desc",
  },
  "hagezi-dga": {
    group: "hagezi-nrd-dga",
    cluster: "security",
    name: "HaGeZi NRD / DGA",
    descKey: "blocklist.source.hageziNrdDga.desc",
  },
  "hagezi-dyndns": {
    group: "hagezi-dyndns",
    cluster: "security",
    name: "HaGeZi Dynamic DNS",
    descKey: "blocklist.source.hageziDyndns.desc",
  },
  "hagezi-hoster": {
    group: "hagezi-hoster",
    cluster: "security",
    name: "HaGeZi Badware Hoster",
    descKey: "blocklist.source.hageziHoster.desc",
  },
};

// Батч 5.4: `name` fields are product names (kept as-is in every locale) and
// each `desc` is now a dictionary key (`descKey`) resolved at render time;
// the cluster titles below are keys too, not a module-level string map.
const BLOCKLIST_CLUSTER_LABEL_KEYS = {
  ads: "blocklist.cluster.ads",
  security: "blocklist.cluster.security",
};
const BLOCKLIST_CLUSTER_ORDER = ["ads", "security"];

async function setBlocklistBundles(enabled, sources) {
  const response = await adminFetch("/admin/blocklist-bundles", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled, sources }),
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  return response.json();
}

// "N h/d ago" - a first-pass relative-time label, same precision level the
// mockup itself shows ("оновлено 3 год тому"), not a claim of second-accuracy.
// Батч 5.4: the hand-rolled Ukrainian-only formatting is now two tPlural()
// keys (one {n} slot each) plus one plain key for "just now".
function blocklistRelativeTime(unixMillis) {
  const deltaMs = Date.now() - unixMillis;
  const hours = Math.floor(deltaMs / 3600000);
  if (hours < 1) {
    return t("blocklist.updated.justNow");
  }
  if (hours < 24) {
    return tPlural("blocklist.updated.hours", hours);
  }
  return tPlural("blocklist.updated.days", Math.floor(hours / 24));
}

// A source refreshes once a day, so no push arrives in between: the
// "updated N h ago" labels are re-worked out here on the same 30 s timer as
// the last-query age, from the absolute time each row carries.
function refreshBlocklistAges() {
  if (cardBusy(blocklistBundlesBody)) {
    return;
  }
  blocklistBundlesBody.querySelectorAll(".meta[data-updated-ms]").forEach((el) => {
    const text = blocklistRelativeTime(Number(el.dataset.updatedMs));
    if (el.textContent !== text) {
      el.textContent = text;
    }
  });
}

function renderBlocklistBundles(status) {
  const bb = status.blocklist_bundles;
  blocklistBundlesBody.textContent = "";

  const heading = document.createElement("h2");
  heading.textContent = t("blocklist.heading");
  blocklistBundlesBody.appendChild(heading);

  if (status.persisted === false) {
    const notPersisted = document.createElement("div");
    notPersisted.className = "notice warn";
    notPersisted.textContent = t("warning.notPersisted");
    blocklistBundlesBody.appendChild(notPersisted);
  }

  const card = document.createElement("div");
  card.className = "rf-card";

  const head = document.createElement("div");
  head.className = "rf-head";
  const title = document.createElement("span");
  title.className = "rf-title";
  title.textContent = t("blocklist.title");
  head.appendChild(title);

  const switchLabel = document.createElement("label");
  switchLabel.className = "switch";
  const switchInput = document.createElement("input");
  switchInput.type = "checkbox";
  switchInput.name = "blocklist-bundles-enabled";
  switchInput.checked = bb.enabled;
  switchInput.setAttribute("aria-label", t("blocklist.heading"));
  const track = document.createElement("span");
  track.className = "track";
  const thumb = document.createElement("span");
  thumb.className = "thumb";
  switchLabel.appendChild(switchInput);
  switchLabel.appendChild(track);
  switchLabel.appendChild(thumb);
  head.appendChild(switchLabel);
  card.appendChild(head);

  // `sources === null` ⇒ "track every currently published source" - shown
  // as every id checked, never resolved into a concrete list here (the same
  // invariant BlocklistBundlesStatusView.sources's own doc states: a client
  // must never echo `None` back as a snapshot). Only an explicit checkbox
  // click below turns this into a concrete Set.
  const trackedSet = new Set(bb.sources === null ? bb.available_sources : bb.sources);

  // Rows come from the union of three id sources, not the bare
  // available_sources list - an id already in `sources`/`loaded` that has
  // dropped out of BLOCKLIST_SOURCE_META (a shipped source removed from a
  // future build) must still show as a removable row, never silently
  // vanish (same reasoning as renderRatingFilter's displayCodes() above).
  const knownIds = new Set(Object.keys(BLOCKLIST_SOURCE_META));
  const orphanIds = new Set();
  (bb.sources || []).forEach((id) => {
    if (!knownIds.has(id)) {
      orphanIds.add(id);
    }
  });
  bb.loaded.forEach((entry) => {
    if (!knownIds.has(entry.id)) {
      orphanIds.add(entry.id);
    }
  });

  const loadedById = new Map(bb.loaded.map((entry) => [entry.id, entry]));

  function rowStatus(ids) {
    const tracked = ids.some((id) => trackedSet.has(id));
    const loaded = ids.map((id) => loadedById.get(id)).filter(Boolean);
    if (!tracked) {
      // A fully-empty selection never gets a "cleared on the next cycle"
      // promise - refresh_all_sources returns before touching the bundle
      // when `sources` is an explicit empty list, so no next cycle ever
      // comes (KNOWN-LIMITATIONS.md). That case is covered by the
      // card-level notice below instead; a per-row promise here would
      // contradict it.
      if (trackedSet.size === 0) {
        return { text: t("blocklist.status.notTracked"), cls: "" };
      }
      return loaded.length > 0
        ? { text: t("blocklist.status.unchecked"), cls: "stale" }
        : { text: t("blocklist.status.notTracked"), cls: "" };
    }
    if (loaded.length === 0) {
      // While bundles are off the updater fetches nothing, so "loading…"
      // would never resolve - show the neutral not-tracked state instead.
      return bb.enabled
        ? { text: t("blocklist.status.loading"), cls: "loading" }
        : { text: t("blocklist.status.notTracked"), cls: "" };
    }
    const failed = loaded.find((entry) => entry.last_error);
    if (failed) {
      return { text: t("blocklist.status.refreshFailed"), cls: "stale" };
    }
    // last_updated is None only alongside last_error (refresh_all_sources'
    // Ok branch always sets Some(now); its Err branch always sets
    // last_error) - `failed` above already catches that case, so Infinity
    // never reaches the ?? below in practice. The guard stays because
    // that's another module's invariant, not something provable from this
    // line alone.
    const oldest = Math.min(...loaded.map((entry) => entry.last_updated ?? Infinity));
    return Number.isFinite(oldest)
      ? { text: blocklistRelativeTime(oldest), cls: "", updatedMs: oldest }
      : { text: "—", cls: "" };
  }

  async function toggleIds(ids) {
    const newSet = new Set(trackedSet);
    const allTracked = ids.every((id) => newSet.has(id));
    ids.forEach((id) => {
      if (allTracked) {
        newSet.delete(id);
      } else {
        newSet.add(id);
      }
    });
    // Re-checking every row yields Some([...8 ids]), not None - a
    // deliberately explicit subset, not an automatic return to "track
    // every future source" (that would silently resurrect the exact
    // freeze-on-echo footgun `sources: Option<Vec<String>>` exists to
    // avoid). There is no UI affordance in this batch to go back to `null`.
    return setBlocklistBundles(bb.enabled, [...newSet]);
  }

  const trackedEmpty = trackedSet.size === 0;
  const desc = document.createElement("p");
  desc.className = "rf-desc";
  // Catalogue size (total rows this card can show) - used for the
  // <summary> count below, which counts what EXISTS, not what's selected.
  const knownRowCount =
    new Set(
      [...knownIds].map((id) => BLOCKLIST_SOURCE_META[id].group),
    ).size + orphanIds.size;
  // What's actually selected right now (advisor-catch: "Активно, N джерел"
  // must move when a source is unchecked, or it's the same fake-count class
  // zoneMeta() already refused for gov-* zones, T-66) - count of *rows*
  // (grouped ids + orphans) with at least one tracked id, not the raw
  // trackedSet.size (which would double-count the merged nrd/dga row).
  const groupedKnownIds = new Map();
  Object.keys(BLOCKLIST_SOURCE_META).forEach((id) => {
    const group = BLOCKLIST_SOURCE_META[id].group;
    if (!groupedKnownIds.has(group)) {
      groupedKnownIds.set(group, []);
    }
    groupedKnownIds.get(group).push(id);
  });
  const trackedRowCount =
    [...groupedKnownIds.values()].filter((ids) => ids.some((id) => trackedSet.has(id))).length +
    [...orphanIds].filter((id) => trackedSet.has(id)).length;

  if (!bb.enabled) {
    desc.textContent = t("blocklist.desc.off");
    card.appendChild(desc);
  } else if (trackedEmpty) {
    desc.textContent = t("blocklist.desc.pipelineNote");
    card.appendChild(desc);
    const emptyNotice = document.createElement("div");
    emptyNotice.className = "notice warn";
    emptyNotice.textContent = bb.active
      ? t("blocklist.emptyNotice.active")
      : t("blocklist.emptyNotice.inactive");
    card.appendChild(emptyNotice);
  } else if (bb.active) {
    desc.textContent = `${tPlural("blocklist.activeCount", trackedRowCount)} ${t(
      "blocklist.desc.pipelineNote",
    )}`;
    card.appendChild(desc);
  } else {
    desc.textContent = t("blocklist.desc.pipelineNote");
    card.appendChild(desc);
    const forkB = document.createElement("div");
    forkB.className = "notice warn";
    forkB.textContent = t("blocklist.forkBNotice");
    card.appendChild(forkB);
  }

  const errorLine = document.createElement("div");
  errorLine.className = "override-error";
  errorLine.setAttribute("role", "status");
  card.appendChild(errorLine);

  const sourcesDetails = document.createElement("details");
  sourcesDetails.className = "bl-sources";
  sourcesDetails.dataset.stateKey = "bl-sources";
  const summary = document.createElement("summary");
  const summaryLabel = document.createElement("span");
  summaryLabel.textContent = t("blocklist.sourcesSummaryTemplate", {
    count: knownRowCount,
  });
  const chev = document.createElement("span");
  chev.className = "chev";
  chev.textContent = "›";
  summary.appendChild(summaryLabel);
  summary.appendChild(chev);
  sourcesDetails.appendChild(summary);

  function buildCheckboxRow(ids, name, rowDesc) {
    const li = document.createElement("li");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = `blocklist-source-${ids[0]}`;
    checkbox.checked = ids.some((id) => trackedSet.has(id));
    checkbox.setAttribute("aria-label", name);
    checkbox.addEventListener("change", async () => {
      errorLine.textContent = "";
      // Disabled for the round trip (advisor-catch: a slow/failed POST left
      // the row showing a selection the server hadn't confirmed, with no
      // in-flight signal - same reasoning as the master switch below) and
      // reverted on failure, mirroring switchInput's own revert (a rejected
      // POST - e.g. an orphan id still in `sources` - must not leave the
      // checkbox showing a selection the server never accepted).
      checkbox.disabled = true;
      try {
        renderBlocklistBundles(await toggleIds(ids));
      } catch (err) {
        checkbox.checked = !checkbox.checked;
        checkbox.disabled = false;
        errorLine.textContent = t("error.generic", {
          message: errorMessage(err),
        });
      }
    });
    li.appendChild(checkbox);
    const row = document.createElement("div");
    row.className = "bl-row";
    const top = document.createElement("div");
    top.className = "bl-row-top";
    const nm = document.createElement("span");
    nm.className = "nm";
    nm.textContent = name;
    top.appendChild(nm);
    const status = rowStatus(ids);
    const meta = document.createElement("span");
    meta.className = status.cls ? `meta ${status.cls}` : "meta";
    meta.textContent = status.text;
    if (status.updatedMs !== undefined) {
      meta.dataset.updatedMs = String(status.updatedMs);
    }
    top.appendChild(meta);
    row.appendChild(top);
    const descLine = document.createElement("p");
    descLine.className = "desc";
    descLine.textContent = rowDesc;
    row.appendChild(descLine);
    li.appendChild(row);
    return li;
  }

  BLOCKLIST_CLUSTER_ORDER.forEach((cluster) => {
    const groupsInCluster = new Map();
    Object.keys(BLOCKLIST_SOURCE_META).forEach((id) => {
      const meta = BLOCKLIST_SOURCE_META[id];
      if (meta.cluster !== cluster) {
        return;
      }
      if (!groupsInCluster.has(meta.group)) {
        groupsInCluster.set(meta.group, []);
      }
      groupsInCluster.get(meta.group).push(id);
    });
    if (groupsInCluster.size === 0) {
      return;
    }
    const sub = document.createElement("div");
    sub.className = "rf-sub";
    sub.textContent = t(BLOCKLIST_CLUSTER_LABEL_KEYS[cluster]);
    sourcesDetails.appendChild(sub);
    const list = document.createElement("ul");
    list.className = "bl-list";
    groupsInCluster.forEach((ids) => {
      const meta = BLOCKLIST_SOURCE_META[ids[0]];
      const baseDesc = t(meta.descKey);
      const rowDesc =
        ids.length > 1
          ? t("blocklist.twoSourcesTemplate", { desc: baseDesc })
          : baseDesc;
      list.appendChild(buildCheckboxRow(ids, meta.name, rowDesc));
    });
    sourcesDetails.appendChild(list);
  });

  if (orphanIds.size > 0) {
    const sub = document.createElement("div");
    sub.className = "rf-sub";
    sub.textContent = t("blocklist.orphanHeading");
    sourcesDetails.appendChild(sub);
    const list = document.createElement("ul");
    list.className = "bl-list";
    orphanIds.forEach((id) => {
      list.appendChild(
        buildCheckboxRow([id], id, t("blocklist.orphanDesc")),
      );
    });
    sourcesDetails.appendChild(list);
  }

  card.appendChild(sourcesDetails);

  switchInput.addEventListener("change", async () => {
    errorLine.textContent = "";
    try {
      renderBlocklistBundles(await setBlocklistBundles(switchInput.checked, bb.sources));
    } catch (err) {
      switchInput.checked = !switchInput.checked;
      errorLine.textContent = t("error.generic", {
        message: errorMessage(err),
      });
    }
  });

  blocklistBundlesBody.appendChild(card);
}

function renderBlocklistBundlesError(err) {
  blocklistBundlesBody.textContent = "";
  const heading = document.createElement("h2");
  heading.textContent = t("blocklist.heading");
  blocklistBundlesBody.appendChild(heading);
  const panel = document.createElement("div");
  panel.className = "error-panel";
  panel.setAttribute("role", "alert");
  panel.textContent = t("error.generic", {
    message: errorMessage(err),
  });
  blocklistBundlesBody.appendChild(panel);
}

async function refreshBlocklistBundles(mode) {
  const again = () => refreshBlocklistBundles(BACKGROUND);
  try {
    const data = await getStatus();
    paint(blocklistBundlesBody, mode, () => renderBlocklistBundles(data), again);
  } catch (err) {
    paint(blocklistBundlesBody, mode, () => renderBlocklistBundlesError(err), again);
  }
}

// T-151 Батч 5.2: kicked off from renderTranslatedCards() - see the comment
// by refreshOverrides() above (own fetch/render cycle, off the 2s poll, same
// reasoning as the doc comment above refreshBlocklistBundles itself).
