//! Embedded web UI served directly by `dnsqb-service` on the same admin
//! channel (T-149) — `GET /admin/ui`, `/admin/ui/main.js`, `/admin/ui/
//! style.css` — replacing the deleted Tauri desktop window (T-52).
//! Compiled into the binary via `include_str!`: no filesystem I/O at
//! runtime, so there is no path parameter and therefore no path-traversal
//! surface to reason about at all.
//!
//! Ported from the former `dnsqb-ui/ui/*` (same layout/labels, same "no
//! local optimistic state, every action refetches" philosophy) with two
//! changes: `window.__TAURI__.core.invoke(...)` calls became same-origin
//! `fetch()` calls (no CORS needed — `dispatch::content_type_is_json`'s
//! CSRF gate on `/admin/config`/`/admin/reset` still applies the same way),
//! and styles moved to an external `style.css` file so this page can ship a
//! strict CSP (no `unsafe-inline`) from the start — the Tauri version never
//! achieved this (T-55, now moot, that crate no longer exists).
//!
//! `default-src 'self'` does **not** restrain `main.js`'s own
//! `innerHTML`-based render — that's Trusted Types, a separate policy this
//! CSP doesn't set. The render is safe today only because nothing in
//! [`crate::AdminStatusResponse`] is domain-derived (booleans/enums/counts
//! only) — a future screen that interpolates a domain into `innerHTML`
//! (e.g. a T-46/T-47 log preview) must revisit this, not assume the CSP
//! above already covers it.

use crate::dispatch::status_response;
use bytes::Bytes;
use http::{header, HeaderName, HeaderValue, Method, Response, StatusCode};
use http_body_util::Full;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const MAIN_JS: &str = include_str!("../ui/main.js");
const STYLE_CSS: &str = include_str!("../ui/style.css");
/// The app icon's 32 px PNG from `assets/gen-icon.py` — reused, not redrawn.
const FAVICON_PNG: &[u8] = include_bytes!("../../../assets/icon/icon-32.png");
/// T-151 Батч 5.2 — flat locale dictionaries (`fieldHelp.*`/`hero.*.{state,detail}`/
/// `zoneDomainCount`), served alongside `main.js` for the same reason: `main.js`
/// fetches its own translated text at runtime rather than shipping it inline.
///
/// T-236 — one `macro_rules!` invocation (not 37 hand-written `include_str!`
/// consts) builds the whole table from a single literal locale-code list.
/// This is purely compile-time codegen — every `include_str!` path is still a
/// literal the compiler resolves at build time, so `dispatch.rs`'s "exact
/// string, no path parameters" route-matching invariant is untouched; the
/// list is deliberately re-typed once more in `dispatch.rs`'s own macro
/// invocation rather than shared, so the two sides stay independently
/// reviewable (drift between them is caught by
/// `dispatch::tests::every_i18n_json_file_is_registered_and_vice_versa`).
macro_rules! i18n_dicts {
    ($($code:literal),+ $(,)?) => {
        pub(crate) const I18N_DICTS: &[(&str, &str)] = &[
            $(($code, include_str!(concat!("../ui/i18n/", $code, ".json")))),+
        ];
    };
}
i18n_dicts!(
    "ar", "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "he", "hi", "hr", "hu", "id",
    "it", "ja", "ko", "lt", "lv", "nb", "nl", "pl", "pt", "ro", "sk", "sl", "sr-Latn", "sv", "sw",
    "th", "tr", "uk", "ur", "vi", "zh",
);

/// Looks up one locale's dictionary by code — the single place both
/// [`serve_i18n`] and this module's own tests read [`I18N_DICTS`] through, so
/// a locale-specific assertion (e.g. `hero.PAUSED.state` in Ukrainian) keeps
/// working after the table grows.
pub(crate) fn i18n_dict(locale: &str) -> Option<&'static str> {
    I18N_DICTS
        .iter()
        .find(|(code, _)| *code == locale)
        .map(|&(_, json)| json)
}

/// `GET /admin/ui` — the config page itself, the only one of the three that
/// carries the strict CSP (the response a browser actually navigates to).
///
/// T-302: `<html lang>` is the browser's own language, not the static `uk`.
/// Firefox reads it while parsing — before `main.js` sets the page's locale —
/// and offered to translate the page "from Ukrainian" even with
/// `translate="no"`. Firefox also judges the language from the text it
/// parses, so the page's own text arrives in that language too
/// ([`localize_page`]), not only after `main.js` loads its dictionary.
pub(crate) fn serve_html(
    method: &Method,
    accept_language: Option<&HeaderValue>,
) -> Response<Full<Bytes>> {
    let lang = page_lang(accept_language);
    let html = localize_page(INDEX_HTML, i18n_dict(lang).unwrap_or_default()).replacen(
        STATIC_LANG,
        &format!("lang=\"{lang}\""),
        1,
    );
    let mut response = respond(method, Bytes::from(html), "text/html; charset=utf-8", true);
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("accept-language"));
    response
}

/// The `lang` attribute `ui/index.html` ships with.
const STATIC_LANG: &str = r#"lang="en""#;

/// `html` with the text of every `data-i18n`, `data-i18n-initial` and
/// `data-i18n-html` element and every `data-i18n-attr` attribute taken from
/// `dict_json` — the same keys `main.js` applies, so the page parses in the
/// language it declares. `data-i18n-initial` marks an element `main.js`
/// fills by id (its text depends on state), so only its first text comes
/// from here. A key the dictionary lacks, a non-string value and an
/// `data-i18n-html` value with `{name}` tokens (the footer's links, built
/// in `main.js`) keep the English text of `ui/index.html`. Both inputs are
/// compiled in; a dictionary that doesn't parse leaves the page English.
fn localize_page(html: &str, dict_json: &str) -> String {
    let Ok(dict) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(dict_json)
    else {
        return html.to_owned();
    };
    let text = |key: &str| dict.get(key).and_then(serde_json::Value::as_str);
    let mut out = String::with_capacity(html.len() + html.len() / 2);
    let mut cursor = 0;
    while let Some(found) = html[cursor..].find(" data-i18n") {
        let marker = cursor + found;
        let (Some(tag_start), Some(tag_len)) = (
            html[cursor..marker].rfind('<').map(|at| cursor + at),
            html[marker..].find('>'),
        ) else {
            break;
        };
        let tag_end = marker + tag_len + 1;
        let tag = &html[tag_start..tag_end];
        out.push_str(&html[cursor..tag_start]);
        out.push_str(&localize_tag(tag, |key| text(key)));
        cursor = tag_end;
        let name: String = tag[1..]
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        let close = format!("</{name}>");
        let Some(content_len) = html[cursor..].find(&close) else {
            continue;
        };
        let content = cursor..cursor + content_len;
        let replacement = if let Some(value) = attr_value(tag, "data-i18n")
            .or_else(|| attr_value(tag, "data-i18n-initial"))
            .and_then(&text)
        {
            Some(escape_html(value, false))
        } else {
            attr_value(tag, "data-i18n-html")
                .and_then(&text)
                .filter(|value| !value.contains('{'))
                .map(str::to_owned)
        };
        if let Some(replacement) = replacement {
            out.push_str(&replacement);
            cursor = content.end;
        }
    }
    out.push_str(&html[cursor..]);
    out
}

/// `tag` with the attribute a `data-i18n-attr="<attr>:<key>"` names set to
/// the dictionary's value.
fn localize_tag<'a>(tag: &str, text: impl Fn(&str) -> Option<&'a str>) -> String {
    let Some((attr, key)) = attr_value(tag, "data-i18n-attr").and_then(|spec| spec.split_once(':'))
    else {
        return tag.to_owned();
    };
    let (Some(value), Some(start)) = (text(key), tag.find(&format!(" {attr}=\""))) else {
        return tag.to_owned();
    };
    let value_start = start + attr.len() + 3;
    let Some(value_len) = tag[value_start..].find('"') else {
        return tag.to_owned();
    };
    format!(
        "{}{}{}",
        &tag[..value_start],
        escape_html(value, true),
        &tag[value_start + value_len..]
    )
}

/// The value of attribute `name` in the start tag `tag`.
fn attr_value<'t>(tag: &'t str, name: &str) -> Option<&'t str> {
    let marker = format!(" {name}=\"");
    let start = tag.find(&marker)? + marker.len();
    let len = tag[start..].find('"')?;
    Some(&tag[start..start + len])
}

fn escape_html(text: &str, in_attribute: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if in_attribute => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// More language ranges than any browser sends; the rest are ignored.
const MAX_LANGUAGE_RANGES: usize = 16;

/// The first `Accept-Language` range that names a page locale, else `en` (the
/// fallback `main.js` uses too). Order, not `q`, decides: browsers list their
/// languages by preference.
fn page_lang(accept_language: Option<&HeaderValue>) -> &'static str {
    accept_language
        .and_then(|value| value.to_str().ok())
        .into_iter()
        .flat_map(|value| value.split(',').take(MAX_LANGUAGE_RANGES))
        .filter_map(|range| range.split(';').next())
        .find_map(|tag| page_locale(tag.trim()))
        .unwrap_or("en")
}

/// `tag` itself or a more specific form of it (`de-AT` → `de`,
/// `sr-Latn-RS` → `sr-Latn`), case-insensitively.
fn page_locale(tag: &str) -> Option<&'static str> {
    I18N_DICTS.iter().map(|&(code, _)| code).find(|code| {
        tag.get(..code.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(code))
            && matches!(tag.as_bytes().get(code.len()), None | Some(b'-'))
    })
}

/// `GET /admin/ui/main.js`.
pub(crate) fn serve_js(method: &Method) -> Response<Full<Bytes>> {
    respond(
        method,
        Bytes::from_static(MAIN_JS.as_bytes()),
        "text/javascript; charset=utf-8",
        false,
    )
}

/// `GET /admin/ui/style.css`.
pub(crate) fn serve_css(method: &Method) -> Response<Full<Bytes>> {
    respond(
        method,
        Bytes::from_static(STYLE_CSS.as_bytes()),
        "text/css; charset=utf-8",
        false,
    )
}

/// `GET /admin/ui/favicon.png`.
pub(crate) fn serve_favicon(method: &Method) -> Response<Full<Bytes>> {
    respond(method, Bytes::from_static(FAVICON_PNG), "image/png", false)
}

/// `GET /admin/ui/i18n/<locale>.json` for any `locale` in [`I18N_DICTS`].
/// `"application/json"` with no `charset` — matches the convention every
/// other JSON response in `dispatch.rs` already uses, unlike the HTML/JS/CSS
/// responses above. `dispatch.rs` only ever calls this with a `locale` its
/// own `I18N_ROUTES` table already proved is registered, but the `None`
/// branch is a real, safe fallback (not a dead one the compiler can prove
/// unreachable) — same "can't prove it to the compiler" shape as `serve()`'s
/// own catch-all 404 arm.
pub(crate) fn serve_i18n(method: &Method, locale: &str) -> Response<Full<Bytes>> {
    match i18n_dict(locale) {
        Some(json) => respond(
            method,
            Bytes::from_static(json.as_bytes()),
            "application/json",
            false,
        ),
        None => status_response(StatusCode::NOT_FOUND),
    }
}

/// Any other method on one of these three paths is 405 — same convention as
/// every other route in `dispatch.rs`. Unlike the four `serve_admin_*`
/// handlers there (T-59), this check is **not** redundant with `dispatch::
/// ROUTES` and stays: these three functions are `pub(crate)`, not private to
/// one call site, and this module's own tests below call them directly,
/// bypassing `dispatch::serve` entirely — removing this check would make
/// those tests describe behavior that no longer exists.
///
/// `frame-ancestors 'none'` is set alongside `default-src 'self'` on the
/// document response, not left to `default-src` alone — `default-src` does
/// not cover framing. Today an untrusted self-signed cert (T-49 still open)
/// incidentally blocks a cross-origin frame from ever completing the TLS
/// handshake; the moment the cert is trust-store-installed, `/admin/ui`
/// would become iframe-able and the provider toggles clickjackable without
/// this header. It's set unconditionally, not contingent on T-49's status.
fn respond(
    method: &Method,
    body: Bytes,
    content_type: &str,
    is_document: bool,
) -> Response<Full<Bytes>> {
    if *method != Method::GET {
        return status_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
    if is_document {
        builder = builder.header(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
        );
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| status_response(StatusCode::INTERNAL_SERVER_ERROR))
}

#[cfg(test)]
mod tests {
    use super::{
        i18n_dict, serve_css, serve_favicon, serve_html, serve_i18n, serve_js, I18N_DICTS,
        INDEX_HTML, MAIN_JS, STYLE_CSS,
    };
    use http::{HeaderValue, Method, StatusCode};

    // T-316: the header and the tab title name the edition. The match makes a
    // new `EditionView` fail to compile here until the page names it too.
    #[test]
    fn every_edition_has_a_name_on_the_page() {
        use crate::admin::EditionView;
        for edition in [EditionView::Desktop, EditionView::Server] {
            let entry = match edition {
                EditionView::Desktop => "DESKTOP: \"Desktop\"",
                EditionView::Server => "SERVER: \"Server\"",
            };
            let wire = serde_json::to_string(&edition).unwrap_or_default();
            assert!(
                entry.starts_with(wire.trim_matches('"')),
                "{wire} vs {entry}"
            );
            assert!(MAIN_JS.contains(entry), "main.js must name {entry}");
        }
        assert!(INDEX_HTML.contains(r#"id="app-edition""#));
    }

    // T-70: MSIX has no uninstall-time code hook, so the danger-zone card is
    // the only place the trusted cert / Credential Manager secrets ever get
    // cleared — it must actually call the real route, warn about the
    // certificate and every secret by name, and say plainly that this does
    // not remove the app itself.
    // Хвиля 14 (T-268): it now asks the tray to run the same full removal as
    // the menu item, so it must also handle both answers of that request.
    #[test]
    fn danger_zone_requests_the_tray_removal_and_names_every_consequence() {
        assert!(INDEX_HTML.contains("uninstall-local-state-btn"));
        assert!(
            MAIN_JS.contains("/admin/request-remove-all"),
            "the button must call the real route"
        );
        assert!(
            !MAIN_JS.contains("/admin/uninstall-local-state"),
            "the old cert-and-secrets-only route is gone"
        );
        for outcome in ["REQUESTED", "danger.trayNotRunning"] {
            assert!(MAIN_JS.contains(outcome), "main.js must handle {outcome}");
        }
        let uk_page = super::localize_page(INDEX_HTML, i18n_dict("uk").unwrap_or_default());
        for word in [
            "сертифікат",
            "TLS-ключ",
            "ключ шифрування журналу й кешу",
            "ключ особистої зони",
            "MaxMind",
            "теку даних",
        ] {
            assert!(
                uk_page.contains(word),
                "the danger-zone warning must name {word} as something it removes"
            );
        }
        assert!(
            uk_page.contains("Параметри Windows, щоб ви видалили сам застосунок"),
            "must say the app itself is removed in Windows Settings afterwards"
        );
        assert!(
            uk_page.contains("підтвердити її треба у вікні DNS Quorum Filter"),
            "must say where the confirm appears"
        );
    }

    // T-96: the passive query-log-persistence warning is rendered only when
    // the flag is true. Батч 5.4 moved the warning's own text into the i18n
    // dictionary - `en.json` is the content check now, `MAIN_JS` only proves
    // the gate and the t() call. T-291: persistence has a UI control, so the
    // warning points at the log card instead of a config-file edit.
    #[test]
    fn main_js_shows_the_persistence_warning_gated_on_the_status_flag() {
        assert!(
            MAIN_JS.contains("status.encrypted_persistence.query_log"),
            "the warning must be gated on the status flag, not always shown"
        );
        assert!(MAIN_JS.contains("app.queryLogPersistWarning"));
        let Some(en) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        assert!(
            en.contains("survives restarts") && en.contains("query log card"),
            "the warning must say history is on disk and where to turn it off"
        );
    }

    // T-97: the cache-persistence warning is the same shape - gated on its own
    // `encrypted_persistence.cache` flag, names `cache.enc`, and tells the
    // operator the config-file edit that turns it off (text lives in
    // en.json since Батч 5.4, see the note above).
    #[test]
    fn main_js_shows_the_cache_persistence_warning_gated_on_the_status_flag() {
        assert!(
            MAIN_JS.contains("status.encrypted_persistence.cache"),
            "the warning must be gated on the status flag, not always shown"
        );
        assert!(MAIN_JS.contains("app.cachePersistWarning"));
        let Some(en) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        assert!(en.contains("cache.enc"));
        assert!(
            en.contains("persist_cache = false"),
            "the warning must tell the operator how to disable persistence"
        );
    }

    // T-138 (Батч 4.5): the personal-zone warning is the same shape - gated
    // on `rating_filter.personal_zone_enabled`, names `personal-zone.enc`,
    // and tells the operator the config-file edit that turns it off (text
    // lives in en.json since Батч 5.4, see the note above).
    #[test]
    fn main_js_shows_the_personal_zone_warning_gated_on_the_status_flag() {
        assert!(
            MAIN_JS.contains("status.rating_filter.personal_zone_enabled"),
            "the warning must be gated on the status flag, not always shown"
        );
        assert!(MAIN_JS.contains("app.personalZonePersistWarning"));
        let Some(en) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        assert!(en.contains("personal-zone.enc"));
        assert!(
            en.contains("[personal_zone] enabled = false"),
            "the warning must tell the operator how to disable it"
        );
    }

    // T-81: DB-IP Lite's CC BY 4.0 licence requires the "IP Geolocation by
    // DB-IP" anchor text AND a link back to db-ip.com in the *same* element,
    // on any page displaying data derived from the database - and this page
    // shows GeoIP-derived country data. Checked quote-agnostically and by
    // proving the two live in one <a>, not as two independent substrings
    // (which would pass with the text in one place and a bare URL in a
    // comment elsewhere - the "hostname appears somewhere" gap). MaxMind's
    // GeoLite2 attribution is likewise required whenever that source is in
    // use (T-80).
    #[test]
    fn index_html_carries_the_required_geoip_data_attributions() {
        let html = INDEX_HTML.replace('\'', "\"");
        // Match the closing tag too, so a mention of the phrase in a comment
        // (which has no `</a>` after it) can't be picked up instead of the
        // real element.
        let Some((before_anchor, _)) = html.split_once("IP Geolocation by DB-IP</a>") else {
            panic!("the db-ip.com-mandated anchor element is missing");
        };
        let Some(tag_start) = before_anchor.rfind("<a ") else {
            panic!("the DB-IP anchor text is not inside an <a> element");
        };
        assert!(
            before_anchor[tag_start..].contains("db-ip.com"),
            "the DB-IP attribution anchor must link back to db-ip.com (CC BY 4.0 requirement)"
        );
        assert!(
            html.contains("creativecommons.org/licenses/by/4.0"),
            "the licence must be named and linked, and it is CC BY 4.0 (not -SA)"
        );
        // Scoped to the <footer id="credits"> slice, not the whole document:
        // since T-162 the string "GeoLite2" also appears in a card heading, so
        // a plain `html.contains("GeoLite2")` would no longer fail if the
        // GeoLite2 line were deleted from the footer (the same "phrase
        // present somewhere" gap the DB-IP assertion above already guards
        // against, reopened on the MaxMind half).
        let Some((_, footer)) = html.split_once("<footer id=\"credits\">") else {
            panic!("the #credits footer element is missing");
        };
        let Some((credits, _)) = footer.split_once("</footer>") else {
            panic!("the #credits footer is not closed");
        };
        assert!(
            credits.contains("GeoLite2") && credits.contains("maxmind.com"),
            "MaxMind GeoLite2 attribution must be in the #credits footer (T-80 advanced mode)"
        );
        // T-180: CrUX (rating-filter "bubble" popularity source) is CC BY 4.0
        // and its attribution must ride in the same footer. The PSL line
        // (MPL-2.0) is required for the same reason - it is used to derive
        // the published lists.
        assert!(
            credits.contains("Chrome UX Report") && credits.contains("Google"),
            "CrUX attribution must be in the #credits footer (T-180, CC BY 4.0)"
        );
        assert!(
            credits.contains("publicsuffix.org") && credits.contains("MPL 2.0"),
            "Public Suffix List attribution must be in the #credits footer (T-180)"
        );
        // T-226(б): not legally required (PDDL/public-domain), but a
        // courtesy credit for the new fresh-install default source, kept
        // alongside the still-required DB-IP line rather than replacing it
        // (an upgraded install's already-on-disk DB-IP file can still be
        // served/classified as such until its first user-country refresh).
        assert!(
            credits.contains("sapics/ip-location-db") && credits.contains("PDDL"),
            "user-country courtesy attribution must be in the #credits footer (T-226(б))"
        );
    }

    #[test]
    fn serve_html_returns_ok_with_a_strict_csp_header() {
        let response = serve_html(&Method::GET, None);
        assert_eq!(response.status(), StatusCode::OK);
        let csp = response
            .headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok());
        assert_eq!(csp, Some("default-src 'self'; frame-ancestors 'none'"));
    }

    // T-302
    #[test]
    fn the_page_language_follows_the_browser() {
        use super::{page_lang, STATIC_LANG};
        assert_eq!(INDEX_HTML.matches(STATIC_LANG).count(), 1);
        for (header, expected) in [
            ("de-DE,de;q=0.9,en;q=0.8", "de"),
            ("sr-Latn-RS", "sr-Latn"),
            ("SR-latn", "sr-Latn"),
            ("sr,uk;q=0.5", "uk"),
            ("zh-CN", "zh"),
            ("ukr", "en"),
            ("", "en"),
            ("*", "en"),
            ("\u{0}", "en"),
        ] {
            let value = HeaderValue::from_str(header).ok();
            assert_eq!(page_lang(value.as_ref()), expected, "{header:?}");
        }
        assert_eq!(page_lang(None), "en");
        let many = format!("{}de", "xx,".repeat(super::MAX_LANGUAGE_RANGES));
        assert_eq!(page_lang(HeaderValue::from_str(&many).ok().as_ref()), "en");
        let response = serve_html(&Method::GET, HeaderValue::from_str("de").ok().as_ref());
        assert_eq!(
            response.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("accept-language")
        );
    }

    #[test]
    fn serve_html_rejects_non_get() {
        assert_eq!(
            serve_html(&Method::POST, None).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn serve_js_has_no_csp_header_but_still_has_nosniff() {
        let response = serve_js(&Method::GET);
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get("content-security-policy").is_none());
        assert!(response.headers().get("x-content-type-options").is_some());
    }

    // T-249: without a <link rel="icon"> every page load logged a
    // `GET /favicon.ico 404`; a data: URI would trip `default-src 'self'`.
    #[test]
    fn serve_favicon_is_a_png_and_the_page_links_it() {
        let response = serve_favicon(&Method::GET);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type"),
            Some(&HeaderValue::from_static("image/png"))
        );
        assert!(response.headers().get("x-content-type-options").is_some());
        assert!(INDEX_HTML.contains(r#"<link rel="icon" href="/admin/ui/favicon.png""#));
        assert_eq!(
            serve_favicon(&Method::POST).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    /// `<html lang>` follows the chosen locale from the first synchronous run of
    /// `main.js`, not only after the async dictionary fetch. Tried against
    /// Firefox's translation offer (Win10 VM smoke 2026-11-27) and did not
    /// stop it - the offer is T-302; this keeps `lang` honest meanwhile.
    #[test]
    fn document_language_is_set_before_the_dictionary_loads() {
        let first_call = MAIN_JS.find("\napplyDocumentLanguage();");
        let dict_wait = MAIN_JS.find("await DICTIONARY_READY;");
        assert!(matches!((first_call, dict_wait), (Some(a), Some(b)) if a < b));
    }

    /// Win10 VM smoke 2026-11-27: `.setup-connected { display: flex }` beat the
    /// user-agent `[hidden]` rule, so "Your browser is connected" showed on a
    /// fresh install before any browser was set up. The display rule must
    /// only apply while the element is not hidden (the T-227 pattern).
    #[test]
    fn browser_connected_line_stays_hidden_until_a_query_arrives() {
        assert!(INDEX_HTML
            .contains(r#"<p id="browser-setup-connected" class="setup-connected" hidden>"#));
        assert!(STYLE_CSS.contains(".setup-connected:not([hidden])"));
        assert!(!STYLE_CSS.contains(".setup-connected {"));
    }

    /// Win10 VM smoke 2026-11-27: the page is already in the user's language,
    /// but the static `lang="uk"` made Edge and Firefox offer "Translate from
    /// Ukrainian" — a machine pass over translated text.
    #[test]
    fn index_html_opts_out_of_browser_translation() {
        assert!(INDEX_HTML.contains(r#"<html lang="en" translate="no">"#));
        assert!(INDEX_HTML.contains(r#"<meta name="google" content="notranslate" />"#));
    }

    /// T-302, VM 2026-12-28: Firefox offered "Translate from Ukrainian" on a
    /// page served `lang="en"` — it reads the text it parses, which was the
    /// Ukrainian fallback until `main.js` loaded its dictionary.
    #[tokio::test]
    async fn the_served_page_text_is_in_the_served_language() {
        use super::{attr_value, escape_html, localize_page};
        use http_body_util::BodyExt;
        assert_eq!(
            localize_page(INDEX_HTML, i18n_dict("en").unwrap_or_default()),
            INDEX_HTML,
            "ui/index.html's own text must be en.json's"
        );
        let tags: Vec<&str> = INDEX_HTML
            .match_indices(" data-i18n")
            .filter_map(|(at, _)| {
                let start = INDEX_HTML[..at].rfind('<')?;
                let end = at + INDEX_HTML[at..].find('>')?;
                Some(&INDEX_HTML[start..=end])
            })
            .collect();
        assert!(tags.len() > 70, "{}", tags.len());
        for &(locale, json) in I18N_DICTS {
            let dict: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(json).unwrap_or_default();
            let page = localize_page(INDEX_HTML, json);
            for tag in &tags {
                assert!(tag.starts_with('<') && !tag.starts_with("<!"), "{tag}");
                let text_key =
                    attr_value(tag, "data-i18n").or_else(|| attr_value(tag, "data-i18n-initial"));
                if let Some(value) = text_key.and_then(|key| dict.get(key)?.as_str()) {
                    let expected = format!(">{}</", escape_html(value, false));
                    assert!(page.contains(&expected), "{locale}: {tag}");
                }
                if let Some(value) = attr_value(tag, "data-i18n-html")
                    .and_then(|key| dict.get(key)?.as_str())
                    .filter(|value| !value.contains('{'))
                {
                    assert!(page.contains(value), "{locale}: {tag}");
                }
                if let Some((attr, value)) = attr_value(tag, "data-i18n-attr")
                    .and_then(|spec| spec.split_once(':'))
                    .and_then(|(attr, key)| Some((attr, dict.get(key)?.as_str()?)))
                {
                    let expected = format!(" {attr}=\"{}\"", escape_html(value, true));
                    assert!(page.contains(&expected), "{locale}: {tag}");
                }
            }
        }
        let response = serve_html(&Method::GET, HeaderValue::from_str("uk").ok().as_ref());
        let bytes = response
            .into_body()
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert!(body.contains(r#"<html lang="uk" translate="no">"#));
        assert!(body.contains(">Підключення браузера</h2>"));
        assert!(!body.contains("Connect your browser"));
    }

    #[test]
    fn localize_page_escapes_text_and_keeps_what_it_cannot_fill() {
        use super::localize_page;
        let html = concat!(
            r#"<p data-i18n="a">A</p><b data-i18n="gone">G</b>"#,
            r#"<p data-i18n-html="h">H</p><p data-i18n-html="links">L</p>"#,
            r#"<input aria-label="X" data-i18n-attr="aria-label:q" />"#,
            r#"<span data-i18n="plural">P</span>"#,
        );
        let dict = r#"{"a":"<b>&</b>","h":"<code>c</code>","links":"see {crux}","q":"say \"hi\"","plural":{"one":"x"}}"#;
        assert_eq!(
            localize_page(html, dict),
            concat!(
                r#"<p data-i18n="a">&lt;b&gt;&amp;&lt;/b&gt;</p><b data-i18n="gone">G</b>"#,
                r#"<p data-i18n-html="h"><code>c</code></p><p data-i18n-html="links">L</p>"#,
                r#"<input aria-label="say &quot;hi&quot;" data-i18n-attr="aria-label:q" />"#,
                r#"<span data-i18n="plural">P</span>"#,
            )
        );
        assert_eq!(localize_page(html, "not json"), html);
    }

    #[test]
    fn serve_css_rejects_non_get() {
        assert_eq!(
            serve_css(&Method::POST).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    // T-151 Батч 5.2 / T-236 — i18n dictionaries. Table-driven over
    // `I18N_DICTS` since T-236 (37 locales, not 2) — see
    // `ui/i18n/GLOSSARY.md` for the translation/plural-category rules these
    // tests check the *shape* of, not the prose itself (no automated test can
    // judge translation quality).

    #[test]
    fn serve_i18n_json_has_expected_content_type_and_no_csp_for_every_locale() {
        for &(code, _) in I18N_DICTS {
            let response = serve_i18n(&Method::GET, code);
            assert_eq!(response.status(), StatusCode::OK, "{code} must serve 200");
            assert_eq!(
                response.headers().get("content-type"),
                Some(&HeaderValue::from_static("application/json")),
                "{code} must serve application/json"
            );
            assert!(
                response.headers().get("content-security-policy").is_none(),
                "{code} must not carry a CSP - only /admin/ui itself does"
            );
            assert!(response.headers().get("x-content-type-options").is_some());
        }
    }

    #[test]
    fn serve_i18n_rejects_non_get_for_every_locale() {
        for &(code, _) in I18N_DICTS {
            assert_eq!(
                serve_i18n(&Method::POST, code).status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{code} must reject POST"
            );
        }
    }

    #[test]
    fn serve_i18n_404s_on_an_unregistered_locale() {
        assert_eq!(
            serve_i18n(&Method::GET, "xx").status(),
            StatusCode::NOT_FOUND,
            "a locale not in I18N_DICTS must 404, not panic or fall back silently"
        );
    }

    #[test]
    fn every_locale_dictionary_is_valid_json() {
        for &(code, json) in I18N_DICTS {
            let Ok(_) = serde_json::from_str::<serde_json::Value>(json) else {
                panic!("{code}.json must be valid JSON");
            };
        }
    }

    // Only the top-level key SET must match across locales - the plural
    // object *shape* is deliberately different per locale (uk:
    // one/few/many/other, en: one/other, per Intl.PluralRules), so a
    // recursive comparison would fail by design. `en` is the reference set
    // (it's the one every other locale is translated from).
    #[test]
    fn every_locale_has_the_same_top_level_key_set_as_en() {
        let Some(en_json) = i18n_dict("en") else {
            panic!("en.json must be registered - it's the reference key set");
        };
        let Ok(serde_json::Value::Object(en)) = serde_json::from_str::<serde_json::Value>(en_json)
        else {
            panic!("en.json must be a JSON object");
        };
        let mut en_keys: Vec<&String> = en.keys().collect();
        en_keys.sort_unstable();
        for &(code, json) in I18N_DICTS {
            let Ok(serde_json::Value::Object(dict)) =
                serde_json::from_str::<serde_json::Value>(json)
            else {
                panic!("{code}.json must be a JSON object");
            };
            let mut keys: Vec<&String> = dict.keys().collect();
            keys.sort_unstable();
            assert_eq!(
                keys, en_keys,
                "{code}.json must translate exactly the same key set as en.json"
            );
        }
    }

    // T-280: `main.js` builds `error.reason.<NAME>` at runtime, so the
    // literal-key test below never sees these keys - this is their only guard.
    // The other 36 locales follow from the key-set parity test above.
    #[test]
    fn every_admin_error_reason_has_a_dictionary_entry() {
        let Some(en_json) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        let Ok(serde_json::Value::Object(en)) = serde_json::from_str::<serde_json::Value>(en_json)
        else {
            panic!("en.json must be a JSON object");
        };
        for reason in crate::admin::AdminErrorReason::ALL {
            let Ok(serde_json::Value::String(name)) = serde_json::to_value(reason) else {
                panic!("{reason:?} must serialize as a string");
            };
            let key = format!("error.reason.{name}");
            assert!(
                matches!(en.get(&key), Some(serde_json::Value::String(_))),
                "en.json has no {key}"
            );
        }
    }

    /// T-236 — measured via a real Chrome's
    /// `Intl.PluralRules(<code>).resolvedOptions().pluralCategories`, not
    /// recalled from memory (see `ui/i18n/GLOSSARY.md`'s own note on this) -
    /// that's the actual ground truth `tPlural()` resolves against at
    /// runtime, so it's what `zoneDomainCount`'s shape must match per locale.
    const EXPECTED_PLURAL_CATEGORIES: &[(&str, &[&str])] = &[
        ("ar", &["zero", "one", "two", "few", "many", "other"]),
        ("bg", &["one", "other"]),
        ("cs", &["one", "few", "many", "other"]),
        ("da", &["one", "other"]),
        ("de", &["one", "other"]),
        ("el", &["one", "other"]),
        ("en", &["one", "other"]),
        ("es", &["one", "many", "other"]),
        ("et", &["one", "other"]),
        ("fi", &["one", "other"]),
        ("fr", &["one", "many", "other"]),
        ("he", &["one", "two", "other"]),
        ("hi", &["one", "other"]),
        ("hr", &["one", "few", "other"]),
        ("hu", &["one", "other"]),
        ("id", &["other"]),
        ("it", &["one", "many", "other"]),
        ("ja", &["other"]),
        ("ko", &["other"]),
        ("lt", &["one", "few", "many", "other"]),
        ("lv", &["zero", "one", "other"]),
        ("nb", &["one", "other"]),
        ("nl", &["one", "other"]),
        ("pl", &["one", "few", "many", "other"]),
        ("pt", &["one", "many", "other"]),
        ("ro", &["one", "few", "other"]),
        ("sk", &["one", "few", "many", "other"]),
        ("sl", &["one", "two", "few", "other"]),
        ("sr-Latn", &["one", "few", "other"]),
        ("sv", &["one", "other"]),
        ("sw", &["one", "other"]),
        ("th", &["other"]),
        ("tr", &["one", "other"]),
        ("uk", &["one", "few", "many", "other"]),
        ("ur", &["one", "other"]),
        ("vi", &["other"]),
        ("zh", &["other"]),
    ];

    // Батч 5.4: generalized from a `zoneDomainCount`-only check (T-236) once
    // `filterControls.fanoutPartiesClause`/`fanoutChecksClause` became the
    // second and third plural-shaped keys - a named check would have missed
    // them silently (tPlural() degrades an unmeasured category to `.other`,
    // so neither Chrome nor this test would have shown a seam). Now walks
    // every object-valued top-level key in each dict, not one hardcoded name.
    #[test]
    fn every_locale_plural_key_has_its_measured_plural_categories() {
        assert_eq!(
            EXPECTED_PLURAL_CATEGORIES.len(),
            I18N_DICTS.len(),
            "EXPECTED_PLURAL_CATEGORIES must cover exactly the locales I18N_DICTS registers - \
             add a row here in the same commit that adds a new locale's JSON file"
        );
        for &(code, categories) in EXPECTED_PLURAL_CATEGORIES {
            assert!(
                categories.contains(&"other"),
                "{code}'s expected-category list must include \"other\" - tPlural()'s fallback"
            );
            let Some(json) = i18n_dict(code) else {
                panic!("{code} must be registered in I18N_DICTS");
            };
            let Ok(serde_json::Value::Object(dict)) =
                serde_json::from_str::<serde_json::Value>(json)
            else {
                panic!("{code}.json must be a JSON object");
            };
            for (key, value) in &dict {
                if !value.is_object() {
                    continue;
                }
                for category in categories {
                    assert!(
                        value[*category].is_string(),
                        "{code}.{key} must have a {category} form"
                    );
                }
            }
        }
    }

    #[test]
    fn main_js_field_help_uses_the_t_helper_not_an_inline_object() {
        assert!(
            MAIN_JS.contains("t(`fieldHelp.${key}`)"),
            "helpDetails must look up field-help text through t(), not a literal \
             FIELD_HELP object"
        );
        assert!(
            !MAIN_JS.contains("FIELD_HELP."),
            "no call site may read the old FIELD_HELP object as a property \
             lookup any more (caught a real bug this way: renderTimeoutConfig \
             kept a literal ${{FIELD_HELP.timeoutMode}} outside helpDetails())"
        );
    }

    #[test]
    fn timeout_config_heading_is_never_rebuilt_by_the_2s_status_poll() {
        // Found in live smoke-testing (2026-09-22): renderTimeoutConfig used to
        // reassign `timeoutConfigBody.innerHTML` wholesale on every 2s poll
        // tick (render() -> renderTimeoutConfig()), which included the
        // field-help <details> in the card heading - so a user-opened "?"
        // tooltip silently snapped shut within ~2s. The heading (and its
        // <details>) must be built exactly once by buildTimeoutConfigHeading(),
        // called only from renderTranslatedCards() (locale change/bootstrap);
        // the poll-driven renderTimeoutConfig() may only touch the separate
        // #timeout-config-fields subtree.
        assert!(
            !MAIN_JS.contains("timeoutConfigBody.innerHTML"),
            "renderTimeoutConfig must not reassign timeoutConfigBody.innerHTML \
             directly - that wipes the field-help <details> on every poll tick"
        );
        assert!(
            MAIN_JS.contains("function buildTimeoutConfigHeading()")
                && MAIN_JS.contains("timeoutConfigBody.appendChild(cardHeading("),
            "the heading must be built once via cardHeading(), same as every \
             other card, not inlined into the poll-driven template"
        );
        assert!(
            MAIN_JS.contains(r#"fields.id = "timeout-config-fields""#)
                && MAIN_JS.contains(r#"document.getElementById("timeout-config-fields")"#),
            "renderTimeoutConfig must target the #timeout-config-fields \
             subtree, not the card's own root element"
        );
    }

    #[test]
    fn main_js_hero_presentation_uses_the_t_helper_for_text() {
        assert!(
            MAIN_JS.contains("tEdition(`hero.${key}.detail`)")
                && MAIN_JS.contains("t(`hero.${key}.state`)"),
            "heroPresentation must look up state/detail text through t(), not a \
             literal string in HERO_PRESENTATION"
        );
    }

    // T-176 — the basic/advanced split is a structural property, so (per the
    // T-59 lesson) the test reads it as data: an explicit expected list of
    // top-level section ids, and which side of the <details> boundary each
    // one sits on. A card silently moved between levels, added, or dropped
    // fails here.

    /// Section ids that must render in the **basic** view — before the
    /// `<details id="advanced-settings">` disclosure.
    const BASIC_SECTION_IDS: &[&str] = &[
        "protection-hero",
        // T-128 — the always-visible rating-filter «bubble» activity badge.
        "rating-filter-badge",
        "filter-controls-body",
        "app-body",
        "browser-setup-body",
        "overrides-body",
        "log-body",
    ];
    /// Section ids that must render **inside** the advanced disclosure.
    const ADVANCED_SECTION_IDS: &[&str] = &[
        "timeout-config-body",
        "providers-body",
        "cache-config-body",
        // Фаза 5, Батч 5.3 — ccTLD-block combobox picker (T-118). Sits right
        // before geoip-body in index.html (both block by a country-derived
        // code); this list doesn't encode ordering, only membership.
        "cctld-block-body",
        "geoip-body",
        "geoip-maxmind-body",
        // T-127/T-111 — the rating-filter «bubble» zone-config card. A niche
        // opt-in, so it lives with the engineering controls.
        "rating-filter-body",
        "danger-zone-body",
    ];

    #[test]
    fn index_html_places_every_section_on_the_expected_side_of_the_advanced_disclosure() {
        let Some((before_details, rest)) =
            INDEX_HTML.split_once("<details id=\"advanced-settings\">")
        else {
            panic!("the advanced-settings <details> disclosure is missing");
        };
        let Some((inside_details, after_details)) = rest.split_once("</details>") else {
            panic!("the advanced-settings <details> is not closed");
        };

        for id in BASIC_SECTION_IDS {
            let marker = format!("id=\"{id}\"");
            assert!(
                before_details.contains(&marker),
                "basic section {id} must render before the advanced disclosure"
            );
            assert!(
                !inside_details.contains(&marker),
                "basic section {id} must not be inside the advanced disclosure"
            );
        }
        for id in ADVANCED_SECTION_IDS {
            let marker = format!("id=\"{id}\"");
            assert!(
                inside_details.contains(&marker),
                "advanced section {id} must render inside the advanced disclosure"
            );
        }
        // The credits footer stays outside both levels, on every render.
        assert!(
            after_details.contains("<footer id=\"credits\">"),
            "the attribution footer must sit outside the advanced disclosure"
        );
    }

    #[test]
    fn advanced_disclosure_is_collapsed_by_default() {
        assert!(
            INDEX_HTML.contains("<details id=\"advanced-settings\">"),
            "the disclosure must exist"
        );
        assert!(
            !INDEX_HTML.contains("<details id=\"advanced-settings\" open"),
            "the disclosure must be collapsed by default - a non-technical user \
             should never land on the engineering controls"
        );
    }

    #[test]
    fn browser_setup_card_carries_the_doh_url_field_and_the_verification_pointer() {
        assert!(INDEX_HTML.contains("id=\"browser-setup-body\""));
        assert!(
            INDEX_HTML.contains("id=\"doh-url\""),
            "the card must show the DoH URL in a copyable field"
        );
        assert!(
            INDEX_HTML.contains("id=\"doh-url-copy\""),
            "the DoH URL must have a copy button (main.js wires it)"
        );
        assert!(
            INDEX_HTML.contains("ERR_ADDRESS_INVALID"),
            "the steps must point at the real browser-uses-local-DoH check, not just \"the site opened\""
        );
    }

    // T-189 — the browser-setup card carries a static step block per browser
    // (advisor: keep them in markup, main.js only unhides one). T-260: one
    // block per browser with that browser's own settings URL (the QA pass
    // found Edge/Opera/Vivaldi landing on the wrong page), a manual picker
    // for what the UA can't tell apart (Vivaldi reports as Chrome), and a
    // per-family verify paragraph (T-258: Firefox's block page differs).
    #[test]
    fn browser_setup_card_has_a_static_step_block_per_browser() {
        for (family, url) in [
            ("chrome", "chrome://settings/security"),
            ("edge", "edge://settings/privacy/security"),
            ("brave", "brave://settings/security"),
            ("opera", "opera://settings/system"),
            ("vivaldi", "vivaldi:settings/network/"),
            ("firefox", "about:preferences#privacy"),
        ] {
            assert!(
                INDEX_HTML.contains(&format!("id=\"browser-steps-{family}\"")),
                "the {family} step block must be present in static markup"
            );
            assert!(
                INDEX_HTML.contains(&format!("<code id=\"settings-url-{family}\">{url}</code>")),
                "the {family} block must name its own settings page {url}"
            );
            assert!(
                INDEX_HTML.contains(&format!("id=\"settings-copy-{family}\"")),
                "the {family} settings URL needs its own copy button"
            );
            assert!(
                INDEX_HTML.contains(&format!("data-browser=\"{family}\"")),
                "the picker must offer {family}"
            );
        }
        assert!(INDEX_HTML.contains("id=\"browser-steps-other\""));
        for id in ["browser-verify-chromium", "browser-verify-firefox"] {
            assert!(INDEX_HTML.contains(&format!("id=\"{id}\"")), "{id} missing");
        }
        for token in ["detectBrowserFamily", "isBrave", "browserFamilyPinned"] {
            assert!(
                MAIN_JS.contains(token),
                "the browser detector must handle {token}"
            );
        }
    }

    // T-257/T-258 — the Firefox block must steer away from "Increased
    // Protection" (it silently falls back to system DNS on every block) and
    // say LibreWolf is unsupported; its verify text must not use Chrome codes.
    #[test]
    fn every_locale_firefox_setup_warns_about_mode_2_and_has_its_own_verify() {
        for &(code, json) in I18N_DICTS {
            let Ok(dict) = serde_json::from_str::<serde_json::Value>(json) else {
                panic!("{code}.json must be valid JSON");
            };
            for key in [
                "browserSetup.firefox.mode2Warning",
                "browserSetup.firefox.librewolf",
                "browserSetup.edge.managedNote",
                "browserSetup.verifyFirefox",
            ] {
                assert!(dict[key].is_string(), "{code}.json must define {key}");
            }
            let Some(verify) = dict["browserSetup.verifyFirefox"].as_str() else {
                panic!("{code}: verifyFirefox");
            };
            assert!(
                !verify.contains("ERR_ADDRESS_INVALID"),
                "{code}: Firefox has no ERR_ADDRESS_INVALID page"
            );
            let Some(verify_chromium) = dict["browserSetup.verify"].as_str() else {
                panic!("{code}: verify");
            };
            assert!(
                verify_chromium.contains("<code>ERR_ADDRESS_INVALID</code>"),
                "{code}: the Chromium verify keeps its <code> markup"
            );
        }
    }

    #[test]
    fn protection_hero_container_exists_for_main_js_to_fill() {
        assert!(
            INDEX_HTML.contains("id=\"protection-hero\""),
            "main.js renders the computed protection status into this container"
        );
    }

    // T-241 follow-up — the page heading shows the running service's own
    // version, mirroring `dnsqb-tray`'s dialog titles (user request, so a
    // screenshot self-identifies which build it came from). Never a
    // fabricated placeholder: the fallback (a pre-T-241 service, or a fetch
    // failure) is the plain title with no version suffix, not a guessed one.
    #[test]
    fn main_js_renders_the_app_title_from_status_app_version() {
        assert!(
            MAIN_JS.contains("appTitle.textContent") && MAIN_JS.contains("status.app_version"),
            "render() must set #app-title's text from status.app_version"
        );
        assert!(
            INDEX_HTML.contains(r#"id="app-title""#),
            "index.html must carry the #app-title element main.js targets"
        );
    }

    // T-188 / T-204 — the cert-trust branch of the hero moved to the server
    // (admin.rs::compute_hero_state, tested there). `main.js` now only renders
    // the CERT_NOT_TRUSTED / CERT_UNKNOWN presentation and wires the install
    // button; it must NOT fetch /admin/cert-status any more (T-211 made that a
    // pure cache read that the 2s status poll already carries).
    #[test]
    fn main_js_renders_the_cert_hero_states_without_its_own_cert_fetch() {
        for key in ["CERT_NOT_TRUSTED", "CERT_UNKNOWN"] {
            assert!(
                MAIN_JS.contains(key),
                "HERO_PRESENTATION must carry a {key} row"
            );
        }
        assert!(
            MAIN_JS.contains("/admin/install-cert"),
            "the install button must call the real route"
        );
        assert!(
            !MAIN_JS.contains("/admin/cert-status") && !MAIN_JS.contains("refreshCertStatus"),
            "the page must not fetch cert-status itself - it rides on status.hero_state"
        );
    }

    // T-176 — the basic-view master + category toggles must call the new
    // atomic route, cover all three categories, and the master switch must
    // never reach for /admin/shutdown (which would kill the admin channel and
    // the tray poll too).
    #[test]
    fn main_js_wires_the_category_toggles_to_the_atomic_route() {
        assert!(
            MAIN_JS.contains("/admin/providers/set-category-enabled"),
            "the category toggles must use the atomic backend route"
        );
        for category in ["SECURITY", "ADS_TRACKERS", "ADULT_CONTENT"] {
            assert!(
                MAIN_JS.contains(category),
                "a basic-view toggle for {category} must be wired"
            );
        }
        assert!(
            MAIN_JS.contains("flipAllCategories"),
            "the master switch flips every category, sequentially"
        );
        assert!(
            !MAIN_JS.contains("/admin/shutdown"),
            "the master switch must not shut the service down - only disable voters"
        );
    }

    // T-176 / T-204 (finding 3-B) — the decisive hero priority ladder
    // (watchdog > offline > paused > 0-voters > cert) moved to the server
    // (admin.rs::compute_hero_state, executed by
    // `admin::hero_and_category_tests`, not just asserted to exist as text —
    // the T-59 lesson). `main.js` must only *render* `status.hero_state`
    // through the HERO_PRESENTATION lookup, never re-derive the ladder.
    #[test]
    fn main_js_renders_the_hero_from_the_server_computed_state() {
        assert!(
            MAIN_JS.contains("heroPresentation(status.hero_state"),
            "render() must map status.hero_state, not recompute it"
        );
        assert!(
            !MAIN_JS.contains("computeProtectionState")
                && !MAIN_JS.contains(r#"status.watchdog === "GAVE_UP""#),
            "the client must not carry the priority ladder any more"
        );
        // Every server variant needs a presentation row (plus the
        // client-only SERVICE_UNREACHABLE synthesised on a failed fetch).
        for key in [
            "SERVICE_UNREACHABLE",
            "WATCHDOG_GAVE_UP",
            "WATCHDOG_RESTARTING",
            "OFFLINE",
            "PAUSED",
            "NO_PROVIDERS",
            "CERT_NOT_TRUSTED",
            "CERT_UNKNOWN",
            "PROTECTED",
        ] {
            assert!(
                MAIN_JS.contains(key),
                "HERO_PRESENTATION must have a {key} row"
            );
        }
    }

    // T-151 Батч 5.2 / T-236 — every HERO_PRESENTATION key's state/detail
    // text must exist in *every* dictionary, not just the one
    // main_js_hero_has_a_dedicated_paused_presentation happens to check. A
    // missing key isn't a crash (t() falls back to the key itself) so
    // nothing else would catch a 10th hero state added later with only some
    // locales' pairs filled in. Already generalized by
    // every_locale_has_the_same_top_level_key_set_as_en for the *set* of
    // keys - this test additionally proves the *specific* hero keys are
    // among them, so a typo in a hero key name (present in every file, so
    // the key-set test alone wouldn't catch it) still fails loudly.
    #[test]
    fn every_hero_presentation_key_has_state_and_detail_in_every_locale() {
        for &(code, json) in I18N_DICTS {
            let Ok(dict) = serde_json::from_str::<serde_json::Value>(json) else {
                panic!("{code}.json must be valid JSON");
            };
            for key in [
                "SERVICE_UNREACHABLE",
                "WATCHDOG_GAVE_UP",
                "WATCHDOG_RESTARTING",
                "OFFLINE",
                "PAUSED",
                "NO_PROVIDERS",
                "CERT_NOT_TRUSTED",
                "FILTERS_DEGRADED",
                "CERT_UNKNOWN",
                "PROTECTED",
            ] {
                for field in ["state", "detail"] {
                    let dict_key = format!("hero.{key}.{field}");
                    assert!(
                        dict[&dict_key].is_string(),
                        "{code}.json must have a string at {dict_key}"
                    );
                }
            }
            assert!(
                dict["hero.PROTECTED.detailWithBlocked"].is_string(),
                "{code}.json: the blocked-count PROTECTED variant needs its own key too"
            );
        }
    }

    // 2026-09-19, direct user request: the locale switcher's own entries
    // must name themselves in their own language (autonym), never
    // translated through CURRENT_LOCALE - same principle as Wikipedia's own
    // interlanguage picker. Deliberately the opposite of every other picker
    // in main.js - GeoIP/ccTLD country names stay CURRENT_LOCALE-translated,
    // user confirmed (DECISIONS.md) - this guards the one place that split
    // decision applies, same "migration guard" pattern as
    // geoip_country_names_migrated_to_intl_display_names above.
    #[test]
    fn locale_switcher_options_name_themselves_not_the_admin_locale() {
        assert!(
            MAIN_JS.contains("new Intl.DisplayNames([code], { type: \"language\" })"),
            "each locale option must ask that language to name itself, not \
             the admin's currently active CURRENT_LOCALE"
        );
        assert!(
            !MAIN_JS.contains("new Intl.DisplayNames([CURRENT_LOCALE], { type: \"language\" })"),
            "must never go back to translating the switcher's own entries \
             through the admin's current interface locale"
        );
        assert!(
            MAIN_JS.contains("option.lang = code;"),
            "each <option> needs its own lang attribute - the document's \
             <html lang> is CURRENT_LOCALE (T-236), so a CJK autonym \
             rendered without this picks up the wrong Han glyph variants \
             for its own script (closing-review advisor-catch)"
        );
    }

    // T-193 / T-204 — the paused hero must name the state and not read as
    // green. (That a pause *outranks* the 0-voters case is the server's job
    // now — `admin::hero_and_category_tests::hero_state_offline_outranks_paused`
    // and the paused-not-protected test.)
    #[test]
    fn main_js_hero_has_a_dedicated_paused_presentation() {
        let Some((_, after)) = MAIN_JS.split_once("PAUSED: {") else {
            panic!("HERO_PRESENTATION.PAUSED must exist");
        };
        let Some((row, _)) = after.split_once("},") else {
            panic!("the PAUSED row must be a bounded object literal");
        };
        assert!(
            row.contains("is-warn"),
            "paused is a warning, not the green is-ok class"
        );
        // T-151 Батч 5.2: the state text itself moved to ui/i18n/<locale>.json -
        // verified against the dictionary, not a literal in main.js any more.
        let Some(uk_json) = i18n_dict("uk") else {
            panic!("uk.json must be registered in I18N_DICTS");
        };
        let Ok(dict) = serde_json::from_str::<serde_json::Value>(uk_json) else {
            panic!("uk.json must be valid JSON");
        };
        assert_eq!(
            dict["hero.PAUSED.state"], "Фільтрацію призупинено",
            "the paused hero must name the state plainly"
        );
    }

    // T-176 — the fan-out privacy line and the pass-through warning moved into
    // the basic view (buildFilterControls), so they render even when the
    // advanced disclosure is collapsed (CLAUDE.md "not buried" / SPEC.md §8.1).
    #[test]
    fn main_js_keeps_the_fanout_and_passthrough_notices_in_the_basic_view() {
        let Some((_, filter_controls)) = MAIN_JS.split_once("function buildFilterControls(") else {
            panic!("buildFilterControls must exist");
        };
        let Some((body, _)) = filter_controls.split_once("\nfunction ") else {
            panic!("buildFilterControls must be a bounded function");
        };
        assert!(
            body.contains("third_party_count"),
            "the fan-out privacy line must render in the basic view"
        );
        assert!(
            body.contains("filtering_active"),
            "the pass-through warning must render in the basic view"
        );
    }

    // T-176 closing-advisor / T-204 — the master switch must never create a
    // voter: turning it on must not opt a user into adult filtering with a
    // preset they never chose (set-category-enabled auto-adds
    // opendns-familyshield to an empty ADULT_CONTENT). That guard is now the
    // server's `master_switch_targets` (admin.rs), executed by
    // `admin::hero_and_category_tests::master_switch_targets_excludes_a_
    // category_with_no_configured_voter`. `main.js` must iterate that field,
    // not re-derive membership.
    #[test]
    fn main_js_master_switch_iterates_the_server_target_list() {
        let Some((_, after)) = MAIN_JS.split_once("async function flipAllCategories(") else {
            panic!("flipAllCategories must exist");
        };
        let Some((body, _)) = after.split_once("\nfunction ") else {
            panic!("flipAllCategories must be a bounded function");
        };
        assert!(
            MAIN_JS.contains("flipAllCategories(true, data.master_switch_targets)")
                && MAIN_JS.contains("flipAllCategories(false, data.master_switch_targets)"),
            "the master switch must be driven by the server's target list"
        );
        assert!(
            !body.contains("entry.category === cat.key"),
            "the client must not re-derive category membership any more"
        );
    }

    // T-176 closing-advisor — the danger-zone sits inside the collapsed
    // <details>, so a two-step confirm that armed its button must reset the
    // label even on the success path, or a re-collapsed disclosure hides a
    // button stuck reading "Точно видалити все?" (the live-verified gap the
    // clear-log button already guards against with its own finally).
    #[test]
    fn main_js_resets_the_danger_zone_confirm_label_after_the_action() {
        let Some((_, after)) = MAIN_JS.split_once("uninstall-local-state-btn") else {
            panic!("the danger-zone button must be wired");
        };
        let window = &after[..after.len().min(2000)];
        assert!(
            window.contains("finally"),
            "the armed confirm label must reset in a finally, not only on success"
        );
    }

    // T-127/T-111 — the rating-filter card must (1) post to the dedicated
    // write route, (2) gate turn-on behind an explicit confirm step (not a
    // bare checkbox — SPEC.md §8.1 "an always-on warning is functionally
    // identical to no warning"), and (3) build the zone picker from the
    // server's own available_lists, not a hard-coded client list, so a new
    // dataset is one const edit server-side (the mockup's Артборд E rationale).
    #[test]
    fn main_js_rating_filter_card_arms_turn_on_and_drives_the_zone_picker_from_the_server() {
        assert!(
            MAIN_JS.contains("/admin/rating-filter"),
            "the card must post to the dedicated rating-filter route"
        );
        assert!(
            MAIN_JS.contains("rating.confirmEnableButton"),
            "turning the bubble on must require an explicit confirm step"
        );
        assert!(
            MAIN_JS.contains("rf.available_lists"),
            "the zone picker must render from status.rating_filter.available_lists, \
             not a hard-coded client constant"
        );
        assert!(
            MAIN_JS.contains("aria-activedescendant"),
            "the hand-rolled combobox must be keyboard-navigable"
        );
        assert!(
            MAIN_JS.contains("setRatingFilter(false,"),
            "turning the bubble off must be immediate (no confirm), unlike turn-on"
        );
        assert!(
            MAIN_JS.contains("!rf.available_lists.includes(code)"),
            "a picked code outside available_lists (a config written before T-127) \
             must still render as a removable row, not be silently hidden"
        );
    }

    // T-227 — the region-matched suggestion is a hint the client only ever
    // *renders*, never silently applies: it must gate on `picked.size` (not
    // pre-check anything) and require the dedicated button click to add it,
    // matching the same "an always-on warning ≡ no warning" cut both ways
    // reasoning as the turn-on confirm step above.
    #[test]
    fn main_js_rating_filter_suggestion_is_a_hint_not_an_auto_pick() {
        assert!(
            MAIN_JS.contains("rf.suggested_list"),
            "the suggestion must come from the server, not be guessed client-side"
        );
        assert!(
            MAIN_JS.contains("picked.size > 0"),
            "the hint must hide the moment the user has picked anything, \
             never contradicting their own edit"
        );
        assert!(
            MAIN_JS.contains("suggestionBtn.addEventListener(\"click\""),
            "adding the suggested zone must require an explicit click, \
             never a pre-checked/auto-applied state"
        );
    }

    // T-122 (Батч 4.2) — a gov-* zone is one blanket suffix, not a
    // popularity count; showing "1 дом." next to it would read as broken
    // (the T-66 "never a fake count" discipline). The picked-zone row must
    // render a coverage label instead of the raw domain count for those.
    #[test]
    fn main_js_shows_coverage_not_a_domain_count_for_a_gov_zone() {
        assert!(
            MAIN_JS.contains(r#"code.startsWith("gov-")"#),
            "zoneMeta must special-case the gov-* blanket-suffix codes"
        );
        assert!(
            MAIN_JS.contains("rating.zone.wholeSpace"),
            "a gov-* zone's row must say it covers a whole domain space, \
             not a misleading single-digit count"
        );
    }

    // T-128 — the always-visible activity indicator: a slot under the hero,
    // filled by renderRatingFilterBadge from the 2s status poll (via
    // render()), and gated on status.rating_filter.enabled so it is an empty
    // div whenever the bubble is off.
    #[test]
    fn main_js_renders_the_rating_filter_badge_from_the_status_poll() {
        assert!(
            INDEX_HTML.contains("id=\"rating-filter-badge\""),
            "the badge needs its slot under the hero"
        );
        assert!(
            MAIN_JS.contains("renderRatingFilterBadge(status.rating_filter)"),
            "the badge must render from the 2s status poll (render()), not go stale"
        );
        assert!(
            MAIN_JS.contains("if (!rf || !rf.enabled)"),
            "the badge must be gated on rating_filter.enabled - empty div when off"
        );
    }

    // T-218 Фаза 7, Батч 7.4 частина 3 — the public blocklist-bundles card.
    // Backend (BlocklistBundlesStatusView, POST /admin/blocklist-bundles) is
    // fully covered by dispatch.rs's own tests (Батч 7.4 частина 2); this
    // batch only adds ui/* markup, so a presence smoke test is the right
    // surface here, same precedent as the other main_js_* tests above.
    #[test]
    fn blocklist_bundles_card_exists_in_the_basic_view_next_to_overrides() {
        assert!(
            INDEX_HTML.contains("id=\"blocklist-bundles-body\""),
            "the card needs its slot"
        );
        let Some(overrides_at) = INDEX_HTML.find("id=\"overrides-body\"") else {
            panic!("overrides card must exist");
        };
        let Some(advanced_at) = INDEX_HTML.find("<details id=\"advanced-settings\">") else {
            panic!("advanced disclosure must exist");
        };
        let Some(bundles_at) = INDEX_HTML.find("id=\"blocklist-bundles-body\"") else {
            panic!("checked above");
        };
        assert!(
            overrides_at < bundles_at && bundles_at < advanced_at,
            "the card must sit in the basic view, after #overrides-body and \
             before <details id=\"advanced-settings\"> - never hidden inside it"
        );
    }

    /// T-279: the log pager pages one fetched window; asking for less than
    /// the whole ring would silently hide its oldest pages.
    #[test]
    fn log_card_fetches_the_whole_log_ring_for_its_pager() {
        let expected = format!(
            "const LOG_FETCH_LIMIT = {};",
            crate::dispatch::MAX_LOG_LIMIT
        );
        assert!(
            MAIN_JS.contains(&expected),
            "main.js must declare {expected} - the service's MAX_LOG_LIMIT"
        );
        assert!(
            MAIN_JS.contains("params.set(\"limit\", String(LOG_FETCH_LIMIT));"),
            "currentLogQuery() must send it"
        );
    }

    #[test]
    fn blocklist_bundles_card_has_its_own_fetch_render_cycle_off_the_2s_poll() {
        assert!(
            MAIN_JS.contains("function renderBlocklistBundles(status)"),
            "render function must exist"
        );
        assert!(
            MAIN_JS.contains("async function refreshBlocklistBundles(mode)"),
            "must have its own refresh cycle, not ride the shared 2s poll \
             (a mid-click checkbox must never revert under an unrelated re-render)"
        );
        assert!(
            MAIN_JS.contains("refreshBlocklistBundles(BACKGROUND);"),
            "must actually be called once on load"
        );
    }

    #[test]
    fn blocklist_bundles_posts_to_the_documented_route() {
        assert!(
            MAIN_JS.contains("adminFetch(\"/admin/blocklist-bundles\""),
            "must POST to the route dispatch.rs registers"
        );
    }

    // The critical invariant carried over from Батч 7.4 частина 2: the
    // master-switch POST must echo `bb.sources` unchanged, never resolve a
    // `null` selection into a concrete id list on the client's own initiative.
    #[test]
    fn blocklist_bundles_master_switch_never_resolves_a_null_selection() {
        assert!(
            MAIN_JS.contains("setBlocklistBundles(switchInput.checked, bb.sources)"),
            "the master switch must forward bb.sources as-is - resolving None \
             into a concrete list here would freeze the \"track everything\" \
             selection the very next time someone flips the switch"
        );
    }

    // Orphan ids (a source id present in a config/loaded bundle but no
    // longer in BLOCKLIST_SOURCE_META) must still render as a removable row,
    // never silently vanish - same reasoning as renderRatingFilter's
    // displayCodes() (see its own test above).
    #[test]
    fn blocklist_bundles_never_silently_hides_an_unknown_source_id() {
        assert!(
            MAIN_JS.contains("orphanIds"),
            "an id outside the static catalogue must still get a row"
        );
    }

    // Фаза 5, Батч 5.3 — the ccTLD-block combobox picker (T-118). Backend
    // (CctldBlockStatusView, POST /admin/cctld-block, validate_cctld_codes)
    // is fully covered by dispatch.rs's/config.rs's own tests (Батч 5.1);
    // this batch only adds ui/* markup, same "presence smoke test" bar as
    // the blocklist-bundles tests above.
    #[test]
    fn cctld_block_card_sits_before_geoip_inside_the_advanced_disclosure() {
        let Some(details_at) = INDEX_HTML.find("<details id=\"advanced-settings\">") else {
            panic!("advanced disclosure must exist");
        };
        let Some(cctld_at) = INDEX_HTML.find("id=\"cctld-block-body\"") else {
            panic!("the card needs its slot");
        };
        let Some(geoip_at) = INDEX_HTML.find("id=\"geoip-body\"") else {
            panic!("geoip card must exist");
        };
        assert!(
            details_at < cctld_at && cctld_at < geoip_at,
            "the card must sit inside the advanced disclosure, before #geoip-body \
             - both block by a country-derived code, ccTLD is the blunter signal"
        );
    }

    #[test]
    fn cctld_block_card_has_its_own_fetch_render_cycle_off_the_2s_poll() {
        assert!(
            MAIN_JS.contains("function renderCctldBlock(status)"),
            "render function must exist"
        );
        assert!(
            MAIN_JS.contains("async function refreshCctldBlock(mode)"),
            "must have its own refresh cycle, not ride the shared 2s poll \
             (a search box being typed into must never revert under an \
             unrelated re-render)"
        );
        assert!(
            MAIN_JS.contains("refreshCctldBlock(BACKGROUND);"),
            "must actually be called (see the next test for exactly where)"
        );
    }

    #[test]
    fn cctld_block_and_geoip_are_reachable_only_from_render_translated_cards() {
        let Some(fn_start) = MAIN_JS.find("function renderTranslatedCards() {") else {
            panic!("renderTranslatedCards must exist");
        };
        // A closing brace at column 0, not the first `}` - the first one would
        // silently truncate the body the day the function gains a nested block.
        let Some(fn_end) = MAIN_JS[fn_start..].find("\n}") else {
            panic!("renderTranslatedCards must be closed");
        };
        let body = &MAIN_JS[fn_start..fn_start + fn_end];
        // After Батч 5.4 every card's text depends on this list: a card left
        // out keeps the previous language after a live locale switch and
        // nothing else fails (hit once during the batch: refreshMaxmind()).
        for call in [
            "applyStaticTranslations()",
            "rebuildTimeoutCard()",
            "refresh()",
            "refreshRatingFilter(BACKGROUND)",
            "refreshBlocklistBundles(BACKGROUND)",
            "refreshOverrides(BACKGROUND)",
            "refreshCacheConfig(BACKGROUND)",
            "refreshMaxmind(BACKGROUND)",
            "refreshProviders(BACKGROUND)",
            "retranslateCustomProviderForm()",
            "refreshGeoip(BACKGROUND)",
            "refreshCctldBlock(BACKGROUND)",
            "rebuildLogCard()",
        ] {
            assert!(
                body.contains(call),
                "renderTranslatedCards() must call {call}"
            );
        }
        assert!(
            body.contains("refreshCctldBlock(BACKGROUND)"),
            "renderTranslatedCards() must call refreshCctldBlock() - its \
             labels come from regionLabel()/Intl.DisplayNames, which \
             depends on CURRENT_LOCALE just like a t()/tPlural() card"
        );
        assert!(
            body.contains("refreshGeoip(BACKGROUND)"),
            "renderTranslatedCards() must call refreshGeoip() too - its \
             datalist labels have the same CURRENT_LOCALE dependency since \
             the COUNTRY_NAMES -> Intl.DisplayNames migration"
        );
        // Батч 5.4: renderMaxmind() gained t() calls, same reasoning as
        // refreshGeoip()/refreshCctldBlock() above - the advisor caught this
        // one missing from the list while planning the batch.
        assert!(
            body.contains("refreshMaxmind(BACKGROUND)"),
            "renderTranslatedCards() must call refreshMaxmind() too - its \
             render path calls t() since Батч 5.4"
        );
        // T-277: the log card's two steps moved into rebuildLogCard(); the
        // filter row must still be built before the first refreshLog().
        let Some(log_start) = MAIN_JS.find("function rebuildLogCard() {") else {
            panic!("rebuildLogCard must exist");
        };
        let Some(log_end) = MAIN_JS[log_start..].find("\n}") else {
            panic!("rebuildLogCard must be closed");
        };
        let log_body = &MAIN_JS[log_start..log_start + log_end];
        match (
            log_body.find("buildLogFilterRow"),
            log_body.find("refreshLog(BACKGROUND)"),
        ) {
            (Some(build), Some(fill)) => assert!(build < fill, "filter row must be built first"),
            _ => panic!("rebuildLogCard() must build the filter row, then refreshLog(BACKGROUND)"),
        }
        // Батч 5.3 removed the old unconditional module-scope `refreshGeoip();`
        // call - calling both it and renderTranslatedCards()'s copy on first
        // load would double-fetch /admin/geoip. Батч 5.4 removed the same
        // shape for refreshMaxmind().
        assert!(
            !MAIN_JS.contains("\nrefreshGeoip();\n"),
            "must not also fire eagerly at module scope any more - that \
             would double-fetch on first load alongside renderTranslatedCards()"
        );
        assert!(
            !MAIN_JS.contains("\nrefreshCctldBlock();\n"),
            "must never gain an eager module-scope call either - same \
             double-fetch risk as refreshGeoip() above"
        );
        assert!(
            !MAIN_JS.contains("\nrefreshMaxmind();\n"),
            "must not also fire eagerly at module scope any more - same \
             double-fetch risk, fixed in Батч 5.4"
        );
    }

    // T-240 regression: customProviderForm() intentionally caches its whole
    // DOM node (T-47, so switching/adding another provider never wipes an
    // in-progress custom-provider entry) - but that cache meant a live
    // setLocale() never revisited its placeholders/aria-labels/options text.
    #[test]
    fn custom_provider_form_is_retranslated_without_rebuilding_or_touching_value() {
        let Some(fn_start) = MAIN_JS.find("function retranslateCustomProviderForm() {") else {
            panic!("retranslateCustomProviderForm must exist");
        };
        let Some(fn_end) = MAIN_JS[fn_start..].find("\n}") else {
            panic!("retranslateCustomProviderForm must be closed");
        };
        let body = &MAIN_JS[fn_start..fn_start + fn_end];
        assert!(
            !body.contains("createElement"),
            "must retranslate the existing cached fields in place, never \
             rebuild the form - that would defeat the T-47 cache this fix \
             is layered on top of"
        );
        for input_value in ["idInput.value", "urlInput.value", "nameInput.value"] {
            assert!(
                !body.contains(input_value),
                "must never touch {input_value} - an in-progress, \
                 unsubmitted entry must survive a locale switch (reading \
                 opt.value off the cat/sig <option>s to relabel them is \
                 fine, that's not user input)"
            );
        }
        // The second T-240 finding, same session: the aria-labels froze too,
        // not just placeholders/option text - a screen-reader-only bug that
        // is easy to fix and re-break separately from the visible text.
        for aria_target in [
            "idInput.setAttribute(\"aria-label\"",
            "nameInput.setAttribute(\"aria-label\"",
            "urlInput.setAttribute(\"aria-label\"",
            "catSelect.setAttribute(\"aria-label\"",
            "sigSelect.setAttribute(\"aria-label\"",
        ] {
            assert!(
                body.contains(aria_target),
                "must refresh {aria_target} too, not just placeholder/option text"
            );
        }
    }

    #[test]
    fn cctld_block_posts_to_the_documented_route() {
        assert!(
            MAIN_JS.contains("adminFetch(\"/admin/cctld-block\""),
            "must POST to the route dispatch.rs registers"
        );
    }

    // Три Б / T-77's own arm-on-add precedent: a save that only removes
    // codes de-risks and must commit immediately, never behind a permanent
    // or unconditional warning banner (CLAUDE.md: "an always-on warning ≡
    // no warning").
    #[test]
    fn cctld_block_save_arms_only_when_the_picked_set_adds_a_code() {
        assert!(
            MAIN_JS.contains("hasAdditions()"),
            "save must distinguish \"adds a code\" from \"only removes\""
        );
        assert!(
            MAIN_JS.contains("cctldBlock.confirmBlockButton"),
            "the armed confirm step's own label must exist"
        );
        assert!(
            MAIN_JS.contains("function resetArming() {"),
            "must be able to un-arm - toggling a code after arming (e.g. \
             removing the very code that triggered it) must not leave a \
             stale confirm step wired to a state that no longer exists"
        );
    }

    // Same "never a silently hidden entry" rule as renderRatingFilter's
    // displayCodes()/blocklist-bundles' orphanIds (see their own tests
    // above) - a code outside CCTLD_CODES (e.g. hand-edited into
    // resolver_config.toml, since validate_cctld_code accepts any
    // syntactically valid 2-letter code) must still render as a removable
    // chip.
    #[test]
    fn cctld_block_never_silently_hides_a_code_outside_the_catalogue() {
        assert!(
            MAIN_JS.contains("!CCTLD_CODES.includes(code)"),
            "a code outside the suggestion catalogue must still get a chip"
        );
    }

    // Батч 5.4 moved the notice's own text out of main.js into the shared
    // warning.notPersisted i18n key (uk.json/en.json + 35 more) - this now
    // counts t()-call sites, not a raw Ukrainian substring that Батч 5.4's
    // own migration was steadily shrinking to zero (it broke this test's
    // original `>= 3` raw-substring assertion once enough cards migrated,
    // exactly as anticipated when the batch was planned).
    #[test]
    fn cctld_block_surfaces_a_failed_persist() {
        assert!(
            MAIN_JS.matches("t(\"warning.notPersisted\")").count() >= 3,
            "the persisted:false notice must exist on this card too - same \
             recurring bug class as #rating-filter-body/#geoip-body (CLAUDE.md: \
             \"a failed disk save must surface persisted: false\")"
        );
        let Some(en) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        assert!(
            en.contains("will not survive a service restart"),
            "the notice's actual text lives in en.json since Батч 5.4"
        );
    }

    // T-151/Батч 5.3: the 249-entry hardcoded English country-name map is
    // gone, replaced by Intl.DisplayNames - guards against it creeping back
    // in alongside the new mechanism, same precedent as the FIELD_HELP/
    // computeProtectionState migration guards above.
    #[test]
    fn geoip_country_names_migrated_to_intl_display_names() {
        assert!(
            !MAIN_JS.contains("COUNTRY_NAMES"),
            "the old static per-code English-name map must be fully gone"
        );
        assert!(
            MAIN_JS.contains("const GEOIP_COUNTRY_CODES = ["),
            "the codes-only replacement must exist"
        );
        assert!(
            MAIN_JS.contains("new Intl.DisplayNames([CURRENT_LOCALE], { type: \"region\" })"),
            "names must come from the browser's own Intl.DisplayNames, not a \
             second hardcoded map"
        );
    }

    // Батч 5.4: a typo'd data-i18n key would render the raw key string on
    // screen (t() echoes a missing key) and no other test would notice -
    // index.html's own Ukrainian fallback text hides it until the dictionary
    // loads. Every key the static markup references must exist in en.json.
    #[test]
    fn every_data_i18n_key_in_index_html_exists_in_the_dictionary() {
        let Some(en_json) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        let Ok(serde_json::Value::Object(en)) = serde_json::from_str::<serde_json::Value>(en_json)
        else {
            panic!("en.json must be a JSON object");
        };
        let mut checked = 0;
        for marker in ["data-i18n=\"", "data-i18n-html=\"", "data-i18n-attr=\""] {
            for (at, _) in INDEX_HTML.match_indices(marker) {
                let rest = &INDEX_HTML[at + marker.len()..];
                let Some(end) = rest.find('"') else {
                    panic!("unterminated {marker} attribute");
                };
                let value = &rest[..end];
                let key = value.rsplit(':').next().unwrap_or(value);
                assert!(
                    en.contains_key(key),
                    "index.html references i18n key {key:?} that en.json doesn't define"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "expected at least one data-i18n reference");
    }

    // Батч 5.4: `t()` echoes a missing key as the raw key string, so a typo'd
    // or never-added key in main.js shows up on screen as e.g.
    // "overrides.addBtn" with no failing test - the Ukrainian text that used
    // to be there is gone. Every string literal in main.js that starts with
    // one of the dictionary's own namespaces must be a real key in en.json.
    // Dynamic keys (`hero.${key}.state`) contain `${` and are skipped - they
    // are covered by the per-family tests above.
    #[test]
    fn every_dictionary_key_literal_in_main_js_exists_in_the_dictionary() {
        const NAMESPACES: &[&str] = &[
            "hero.",
            "error.",
            "app.",
            "warning.",
            "common.",
            "timeoutConfig.",
            "overrides.",
            "cacheConfig.",
            "cctldBlock.",
            "geoip.",
            "maxmind.",
            "log.",
            "providers.",
            "filterControls.",
            "browserSetup.",
            "advanced.",
            "danger.",
            "selftest.",
            "rating.",
            "blocklist.",
            "footer.",
            "fieldHelp.",
            "localeSwitcher.",
        ];
        let Some(en_json) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        let Ok(serde_json::Value::Object(en)) = serde_json::from_str::<serde_json::Value>(en_json)
        else {
            panic!("en.json must be a JSON object");
        };
        let mut checked = 0;
        for (at, _) in MAIN_JS.match_indices('"') {
            let rest = &MAIN_JS[at + 1..];
            let Some(end) = rest.find('"') else {
                continue;
            };
            let lit = &rest[..end];
            // "maxmind.com" is the footer link's anchor text (FOOTER_LINK_VARS),
            // not a dictionary key - it only collides with the `maxmind.` namespace.
            if !NAMESPACES.iter().any(|ns| lit.starts_with(ns))
                || lit == "maxmind.com"
                || lit.contains("${")
                || lit.contains(char::is_whitespace)
            {
                continue;
            }
            assert!(
                en.contains_key(lit),
                "main.js references dictionary key {lit:?} that en.json doesn't define"
            );
            checked += 1;
        }
        assert!(
            checked > 100,
            "expected well over 100 key literals, saw {checked}"
        );
    }

    /// `{ident}` placeholder names in `text`, sorted and deduplicated.
    fn placeholder_tokens(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else {
                break;
            };
            let ident = &after[..close];
            if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.push(ident.to_owned());
            }
            rest = &after[close + 1..];
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Tag names (with a leading `/` for closers) of every `<...>` in `text`, in
    /// order and NOT deduplicated - three `<code>` pairs must stay three pairs.
    fn html_tags(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find('<') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('>') else {
                break;
            };
            let name = after[..close]
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");
            out.push(name.to_ascii_lowercase());
            rest = &after[close + 1..];
        }
        out
    }

    // Батч 5.4 (advisor, closing review): t() substitutes `{name}` tokens with
    // replaceAll per supplied var, so a translation that misspells or drops a
    // token renders a literal "{message}" (or an error notice with the error
    // missing) on screen - and ~30 templated keys were machine-translated into
    // 35 locales with no guard beyond the footer's own. en.json is the
    // reference: a string key must carry the identical token set in every
    // locale; a plural (object) key may only use `{n}`, at most once per form
    // (tPlural() uses .replace, not .replaceAll - a second `{n}` would render
    // literally). Presence of `{n}` is deliberately NOT required: he/ar
    // one/two forms legitimately spell the number out.
    #[test]
    fn every_locale_keeps_the_placeholder_tokens_of_the_reference_string() {
        // CLDR categories that are exactly one integer, so a form may spell the
        // number out instead of using `{n}` (lv `zero` is NOT one: it covers 0, 10,
        // 20, 11-19, ... - "no domains" there would show for 10 domains; found in lv
        // `zoneDomainCount` from T-236 and in Батч 5.4's lv forms).
        const EXACT_INTEGER_FORMS: &[(&str, &str)] = &[
            ("ar", "zero"),
            ("ar", "one"),
            ("ar", "two"),
            ("he", "one"),
            ("he", "two"),
        ];
        let Some(en_json) = i18n_dict("en") else {
            panic!("en.json must be registered");
        };
        let Ok(serde_json::Value::Object(en)) = serde_json::from_str::<serde_json::Value>(en_json)
        else {
            panic!("en.json must be a JSON object");
        };
        let mut string_keys_with_tokens = 0;
        for &(code, json) in I18N_DICTS {
            let Ok(serde_json::Value::Object(dict)) =
                serde_json::from_str::<serde_json::Value>(json)
            else {
                panic!("{code}.json must be a JSON object");
            };
            for (key, reference) in &en {
                let Some(value) = dict.get(key) else {
                    continue;
                };
                match (reference, value) {
                    (serde_json::Value::String(want), serde_json::Value::String(got)) => {
                        let expected = placeholder_tokens(want);
                        if code == "en" && !expected.is_empty() {
                            string_keys_with_tokens += 1;
                        }
                        assert_eq!(
                            placeholder_tokens(got),
                            expected,
                            "{code}.{key} must carry exactly the placeholder tokens en.json does"
                        );
                        // Markup inside a value reaches a real HTML parser
                        // (innerHTML / data-i18n-html): a machine translation that
                        // wrote `<code>x<code>` (missing slash) would silently
                        // swallow the rest of the paragraph in that one locale.
                        assert_eq!(
                            html_tags(got),
                            html_tags(want),
                            "{code}.{key} must keep en.json's exact HTML tag sequence"
                        );
                        assert_eq!(
                            got.matches('<').count(),
                            want.matches('<').count(),
                            "{code}.{key} has a different number of `<` than en.json (unterminated tag?)"
                        );
                    }
                    (serde_json::Value::Object(_), serde_json::Value::Object(forms)) => {
                        for (form, text) in forms {
                            let Some(text) = text.as_str() else {
                                panic!("{code}.{key}.{form} must be a string");
                            };
                            let tokens = placeholder_tokens(text);
                            assert!(
                                tokens.iter().all(|t| t == "n"),
                                "{code}.{key}.{form} may only use the {{n}} placeholder, saw {tokens:?}"
                            );
                            assert!(
                                text.matches("{n}").count() <= 1,
                                "{code}.{key}.{form} has more than one {{n}} - tPlural() only substitutes the first"
                            );
                            // No `{n}` only where the category is one exact integer.
                            assert!(
                                text.contains("{n}")
                                    || EXACT_INTEGER_FORMS.contains(&(code, form.as_str())),
                                "{code}.{key}.{form} has no {{n}}, but that category is not a single exact integer"
                            );
                        }
                    }
                    _ => panic!(
                        "{code}.{key} must have the same JSON shape (string/object) as en.json"
                    ),
                }
            }
        }
        assert!(
            string_keys_with_tokens > 20,
            "expected well over 20 templated keys, saw {string_keys_with_tokens}"
        );
    }

    // Батч 5.4 (footer): the licence links reach the translated sentence
    // through `{name}` tokens. A locale that dropped one would silently lose
    // a legally-required attribution (CC BY 4.0: DB-IP and CrUX) with no
    // other test noticing - the English fallback in index.html hides it
    // until the dictionary loads.
    #[test]
    fn every_locale_footer_attribution_keeps_every_required_link_token() {
        const GEOIP: &[&str] = &["{sapics}", "{pddl}", "{dbip}", "{ccby}", "{maxmind}"];
        const CRUX: &[&str] = &["{crux}", "{ccby}", "{psl}", "{mpl}"];
        for &(code, json) in I18N_DICTS {
            let Ok(serde_json::Value::Object(dict)) =
                serde_json::from_str::<serde_json::Value>(json)
            else {
                panic!("{code}.json must be a JSON object");
            };
            for (key, tokens) in [
                ("footer.geoipAttribution", GEOIP),
                ("footer.cruxAttribution", CRUX),
            ] {
                let Some(serde_json::Value::String(text)) = dict.get(key) else {
                    panic!("{code}.json must define {key} as a string");
                };
                for token in tokens {
                    assert!(
                        text.contains(token),
                        "{code}.{key} dropped the required link token {token}"
                    );
                }
            }
        }
        for token in [
            "FOOTER_LINK_VARS",
            "https://db-ip.com",
            "IP Geolocation by DB-IP",
        ] {
            assert!(
                MAIN_JS.contains(token),
                "main.js must own the mandated attribution link {token:?}"
            );
        }
    }

    // T-247: since T-226(б) the default GeoIP source is `user-country`; the
    // MaxMind card's "not configured" line kept naming DB-IP Lite in every locale.
    #[test]
    fn every_locale_maxmind_not_configured_names_the_real_default_source() {
        for &(code, json) in I18N_DICTS {
            let Ok(dict) = serde_json::from_str::<serde_json::Value>(json) else {
                panic!("{code}.json must be valid JSON");
            };
            let Some(text) = dict["maxmind.notConfiguredStatus"].as_str() else {
                panic!("{code}.json must define maxmind.notConfiguredStatus");
            };
            assert!(
                text.contains("user-country") && !text.contains("DB-IP"),
                "{code}.maxmind.notConfiguredStatus must name user-country, not DB-IP: {text:?}"
            );
        }
    }

    // TASKS.md's own reconciliation requirement: a ccTLD code set is not a
    // reprint of GeoIP's ISO 3166-1 code set.
    #[test]
    fn cctld_codes_reconcile_the_documented_deltas_from_geoip() {
        assert!(
            MAIN_JS.contains("GEOIP_COUNTRY_CODES.map((code) => code.toLowerCase()).concat([")
                && MAIN_JS
                    .replace("\r\n", "\n")
                    .contains("\"uk\",\n  \"eu\",\n  \"su\","),
            "must add the three real ccTLDs TASKS.md named that aren't ISO \
             3166-1 codes (uk/eu/su) - and no others, without re-litigating \
             the .tp exclusion rationale documented in main.js"
        );
        assert!(
            MAIN_JS.contains("cctldBlock.sovietUnionLabel"),
            "su must carry an explicit override label - Intl.DisplayNames' \
             own CLDR data resolves SU to \"Russia\", which is misleading \
             for a block-list UI where .su is a separate, still-live \
             namespace from .ru"
        );
        let Some(uk) = i18n_dict("uk") else {
            panic!("uk.json must be registered");
        };
        assert!(
            uk.contains("Колишній СРСР"),
            "the override label's actual text lives in uk.json since Батч 5.4"
        );
    }
}
