=== Dfence ===
Contributors: itsmeshafat
Tags: security, bot protection, firewall, rate limiting, spam protection
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.9.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Adaptive WordPress security and bot protection with explainable decisions. Monitor-only by default — nothing blocks legitimate visitors by surprise.

== Description ==

Dfence inspects HTTP requests at the application layer and records explainable security events: what happened, why (rule, signal, or threshold), and how to recover. Every decision carries a trace you can read in the dashboard.

Core features:

* **Request inspection** for frontend, login, REST, XML-RPC, admin and admin-ajax requests.
* **Attack indicators**: XSS, SQL injection, path traversal, command injection, bot signals, anomaly signals.
* **Smart Rules**: no-code URL/query/source policies with simulation, priorities, and import/export. New rules always land disabled and in dry-run.
* **Rate limiting** with endpoint-specific token buckets (login, REST, admin-ajax, checkout, XML-RPC, frontend) and honest backend guarantees (atomic Redis when available; database fallback otherwise — the dashboard always shows which backend is active).
* **Low-false-positive browser challenges** (signed, short-lived, server-side state) that never claim to be human proof.
* **IP management**: temporary restrictions, CIDR ranges, and allow entries.
* **Safe mode and recovery**: one-click enforcement-off, time-limited strict mode, and wp-admin that is never blocked by Dfence rules.
* **Two-factor login (TOTP)**: enroll any authenticator app from your profile, with single-use recovery codes.
* **Local only**: no visitor data leaves the site, and protection never depends on any external server.

Dfence is free and fully functional, with no locked features and no licence check of any kind: unlimited Smart Rules (nested groups, every operator including regex, every field), unlimited custom rate-limit profiles, unlimited event retention, CAPTCHA, hardening toggles, country lists, file-integrity scanning, attack alerts, and adaptive rate limiting.

== Installation ==

1. Upload the `dfence` folder to `/wp-content/plugins/`, or install the zip via Plugins > Add New.
2. Activate the plugin.
3. Open **Dfence** in the admin sidebar (Dashboard, Events, Smart Rules, IP Management, Settings).
4. Stay in Monitor mode first: browse the site, review recorded events, simulate rules, then enable enforcement when you are satisfied.

== Frequently Asked Questions ==

= Does it block anything by default? =
No. A fresh install runs in monitor mode: decisions are computed and logged with a trace, nothing is enforced. Enforcement is opt-in per mode and per rule (dry-run stays on until you turn it off).

= Will Dfence lock me out of wp-admin? =
No. wp-admin and admin-ajax requests are structurally exempt from enforcement, authenticated administrators hitting wp-login are exempt, and the posture bar's safe-mode escape is one click away on every Dfence screen.

= Does it send data to a cloud service? =
No. Request inspection is entirely local: no visitor data leaves the site, and protection never depends on any external service. The only outbound requests are the optional ones listed under External services (crawler DNS verification, checksum downloads, CAPTCHA if configured).

= Are there limits on rules or features? =
No. There are no rule, condition, profile or retention limits, and no feature is locked behind a licence.

= Does a browser challenge prove a visitor is human? =
No, and Dfence never claims that. The standard challenge raises automation cost and is treated as a signal, never a blanket allow.

== Privacy ==

Dfence stores security events locally in your WordPress database:

* Request metadata: time, method, path, decision, reason code, risk score, source class, user-agent class, bounded body-inspection **signals**.
* Client identifiers are stored only as **keyed hashes** by default; storing raw IPs is an off-by-default setting.
* Dfence never logs cookies, passwords, authorization headers, tokens, full request bodies, or query values.
* Events are purged automatically on the retention schedule you configure (default 7 days).
* No telemetry: Dfence contains no analytics and never reports usage to anyone.

= External services =
Request inspection is fully local (all fonts, scripts, and styles are bundled). Outbound requests happen only for the features below, and only when you use them:

* **Verified-crawler DNS check** (off by default, opt-in in Settings): for a visitor that claims to be a bot, the plugin asks DNS (your server's configured resolver) to look up that visitor's IP, then confirms the hostname resolves back to the same IP. This is how Googlebot/Bingbot claims are checked. It only runs once you turn it on in Settings; until then, claimed crawlers are simply treated as unverified.
* **Daily email report** (off by default, opt-in in Settings): sends a plain-text summary (request counts, top paths) to the site admin or a recipient you configure. No report is scheduled or sent until you enable it in Settings.
* **File-integrity scan** (manual or daily when enabled): downloads checksum lists from api.wordpress.org. No site data is sent.
* **CAPTCHA** (only if you configure a key): the widget is loaded from your chosen provider's CDN and the visitor's token is verified with that provider. Cloudflare Turnstile (https://www.cloudflare.com/website-terms/), Google reCAPTCHA (https://policies.google.com/privacy), hCaptcha (https://www.hcaptcha.com/privacy).
* **WordPress.org updates**: standard plugin/theme/core update checks.

Dfence does not send any visitor data to the developer; there is no account, licence server, or cloud dependency.

== Development ==

Bundled third-party assets (licence files ship with the plugin):

* Chart.js 4.6.3 (MIT) — `assets/js/chart.umd.min.js`, licence in `assets/js/LICENSE-chartjs.txt`. Dashboard trend chart only; loaded locally, never from a CDN.
* DB-IP Lite country database (CC BY 4.0, https://db-ip.com) — `assets/geoip/country-lite.dat`, for optional country lists.
* Fraunces and IBM Plex Sans/Mono fonts (SIL Open Font License 1.1) — `assets/fonts/OFL.txt`. Self-hosted; no webfont CDN is contacted.

== Screenshots ==

1. Dashboard with posture bar, mode controls, and event counts.
2. Events log with filters and a per-event decision trace.
3. Smart Rules with simulation, priorities, and import/export.
4. IP management with temporary restrictions and allow entries.
5. Settings: retention, trusted proxies, and diagnostics.
6. Rate limiting: endpoint-specific token-bucket profiles (login, checkout, search, and more).
7. Reports & alerts, and country blocking.
8. Security: two-factor login policy, hardening toggles, and file-integrity scanning.
9. Smart Rules visual builder, with simulation against a sample request.
10. Two-factor login enrollment: authenticator app setup and single-use recovery codes.

== Changelog ==

= 0.9.2 =
* Crawler DNS verification (PTR/forward lookups on the visitor IP) is now off by default; it is opt-in from Settings > Network & proxies.
* Fixed an activation bug where reactivating the plugin could silently reset enforcement mode, trusted proxies and custom rate profiles back to defaults, re-enabling blocking a site had turned off.
* `REQUEST_METHOD` is now checked against an allowlist of known HTTP methods instead of only length-checked.

= 0.9.1 =
* Activation no longer records the schema as installed if table creation fails; the file-integrity table's path index is now a 191-character prefix so it fits MySQL's key-length limit on older/restricted configurations.
* Fixed a file-integrity scanner check that used `function_exists()` on the `WP_PLUGIN_DIR` constant instead of `defined()`, which made it skip the regular plugins directory.

= 0.9.0 =
* Fully functional build (Guideline 5): every rule, condition, nesting depth, custom profile and retention window is unlimited and no feature is locked behind a licence. The premium-only split is gone from this build.
* Hardening no longer writes to uploads/.htaccess; the rule is offered as server configuration to copy.
* Two-factor failed attempts are counted atomically, so concurrent guesses cannot bypass the attempt limit.
* Path and query names are sanitized before storage; decoded rule JSON is field-sanitized before persistence.
* The delete confirmation is a properly quoted JavaScript string; challenge transients use a full-length prefix.
* Chart.js updated to 4.6.3. Crawler DNS verification can be turned off in Settings.

= 0.8.8 =
* Plugin Check is now completely clean (0 errors, 0 warnings on the
  free build): ignore annotations placed where the sniffs report,
  with justifications (custom-table queries are all prepared; the
  two core-name warnings and the visitor-path nonce sites are
  documented false positives). The Account menu item is only
  registered when the licensing SDK is present, so this build's
  menu has no dead-end entries. No functional changes.

= 0.8.7 =
* Follow-up to the Plugin Check pass: rule-listing queries restructured
  so every value is bound by prepare() inline. No functional changes.

= 0.8.6 =
* Plugin Check findings addressed: text domain aligned to the slug
  (dfence), nonce verification moved to the point of use in
  every admin handler, view nonces on filter forms and notice
  redirects, prepared-statement argument counts made statically
  verifiable, and input unslashing/sanitization tightened. No
  functional changes.

= 0.8.5 =
* Branding: the plugin is now presented as "Dfence" (slug:
  dfence). No functional changes.

= 0.8.4 =
* Two-factor policy fix: administrators who have not enrolled yet are
  reminded (dismissible notice) but are no longer blocked at the code
  step — the gate now applies to enrolled accounts only, as documented.
  Includes the 0.8.3 WordPress.org compliance pass.

= 0.8.3 =
* WordPress.org compliance pass: edition-restricted features no longer
  render locked/disabled UI in the free build (the sections simply do
  not exist there), the two-factor enrollment reminder is dismissible
  (30-day snooze per user), and the readme describes only this build's
  behaviour. No functional changes.

= 0.8.2 =
* Uninstall fix: deleting the plugin now actually removes all data
  (tables, options, transients, user meta, cron hooks). Previously a
  standard uninstall could leave data behind.

= 0.8.1 =
* Packaging fix: premium-only code paths are fully excluded from this
  build (verified: no provider endpoints, no outbound-request code).
  No behaviour change.

= 0.8.0 =
* Dashboard layout overhaul: every admin screen now renders inside a
  contained shell (max 1240px) on a 12-column grid — KPI stat row,
  wide chart card beside a side column, paired list cards, framed
  tables. Form fields are constrained (numbers 160px, text 360-420px,
  textareas 560px) with label-above-control rows and proper checkbox
  rows; diagnostics use a two-column grid. The dashboard chart fills
  its card (no dead space) and Latest events now paginates with a
  per-page selector. Visual change only.

= 0.7.0 =
* Design system v3: the admin follows a component-token system
  (OKLCH role tokens, 10px card radius, 36px controls, ring-style
  focus states). Pure CSS custom properties; no framework runtime
  ships. Settings is regrouped into card sections (Retention &
  privacy, Network & proxies, Rate limiting, Security, Diagnostics).
  Visitor challenge and two-factor pages re-skinned to match;
  dashboard chart series updated.

= 0.4.0 =
* Two-factor login (TOTP): enroll from your profile with any
  authenticator app, eight single-use recovery codes, replay-safe
  codes, 5-attempt throttle and a break-glass constant. Secrets are
  encrypted at rest; recovery codes are stored only as hashes.
  Application passwords remain the sanctioned API bypass.
* Settings gains a two-factor policy (asks administrators to enroll —
  never locks out an unenrolled account).

= 0.1.3 =
* Events CSV export via admin-post (clean streamed download).

= 0.1.2 =
* Admin: KPI dashboard with Chart.js trends, paged Events/Rules/IPs
  with totals, rule Edit/dry-run/duplicate/bulk actions, events CSV
  export, trace actions, profile editing.

= 0.1.0 =
* Milestone 0-10: plugin foundation, PSR-4 autoloading, lifecycle, schema management.
* Passive request observer with trusted-proxy-aware client IP resolution and bounded normalization.
* Decision engine with deterministic precedence, full trace, and monitor-only default.
* Smart Rules: validator, matcher, simulation, import/export, and a visual builder.
* Rate limiting: token bucket, four storage backends with honest guarantees, endpoint profiles.
* Browser challenges with signed one-time tokens, proof-of-work, replay and attempt caps.
* Detection: XSS, SQLi, path traversal, command injection, bot and anomaly signals, FCrDNS crawler verification.
* Admin shell: Dashboard, Events, Smart Rules, IP Management, Settings with a sticky posture bar.
* Enforcement: 403/429/challenge responses, safe mode, time-limited strict mode, admin lockout safeguards.

== Upgrade Notice ==

= 0.9.0 =
All features are now unlocked and unlimited in this build, with security fixes (atomic 2FA attempt counting, input sanitization). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.8 =
Plugin Check clean (0 errors, 0 warnings); no functional changes. Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.7 =
Internal query restructure (no functional changes). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.6 =
Plugin Check remediation (text domain + nonce hardening). No functional changes. Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.5 =
Name presentation change only ("Dfence"). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.4 =
Two-factor policy fix (unenrolled admins are reminded, never locked out). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.3 =
Compliance pass (no functional changes). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.2 =
Uninstall cleanup fix (data now fully removed on delete). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.1 =
Packaging fix (premium-code stripping). Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.8.0 =
Dashboard layout overhaul (contained grid, card sections, constrained fields). Visual change only. Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.7.0 =
Design system v3. Visual change only; no behaviour changes. Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.4.0 =
Two-factor login (TOTP) with recovery codes. Monitor-only by default; enable enforcement after reviewing simulated decisions.

= 0.1.0 =
First release. Monitor-only by default; enable enforcement after reviewing simulated decisions.
