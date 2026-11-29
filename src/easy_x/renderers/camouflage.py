"""Deterministic camouflage site rendering for the four archetypes."""

import hashlib
import html
import json
import random
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from easy_x.domain.errors import ConfigError
from easy_x.domain.validators import validate_fqdn

CamouflageArchetype = Literal["login", "status", "docs", "studio"]

_PLACEHOLDER_RE = re.compile(r"__[A-Z0-9_]+__")
_BRANDS = ("Northwind", "Meridian", "Cobalt", "Aster", "Vantage", "Lumen", "Halcyon", "Beacon")
_ACCENTS = ("#2f6df6", "#0f9d8a", "#c2410c", "#7c3aed", "#0e7490", "#b91c1c")
_RADII = ("6px", "10px", "14px", "18px")
_TINTS = ("#f5f7fb", "#f7f6f2", "#f2f7f5", "#f6f4fa")
_COPY: Mapping[CamouflageArchetype, tuple[tuple[str, str], ...]] = {
    "login": (
        (
            "Sign in to your workspace",
            "Use your company account to reach the operations console.",
        ),
        (
            "Welcome back",
            "Re-authenticate to resume the session you left open.",
        ),
    ),
    "status": (
        (
            "All Systems Operational",
            "Every monitored service is serving traffic from the primary region.",
        ),
        (
            "Service Health Overview",
            "Live availability for the public API and its backing services.",
        ),
    ),
    "docs": (
        (
            "Platform Documentation",
            "Reference material for the API, the SDKs and the deployment tooling.",
        ),
        (
            "Developer Handbook",
            "Guides, schemas and runbooks maintained by the platform team.",
        ),
    ),
    "studio": (
        (
            "Design Studio",
            "Shared workspace for interface explorations and design reviews.",
        ),
        (
            "Product Studio",
            "Prototypes, component libraries and research notes in one place.",
        ),
    ),
}
_TAGLINES: Mapping[CamouflageArchetype, str] = {
    "login": "Protected by single sign-on",
    "status": "Status refreshes every 60 seconds",
    "docs": "Documentation is versioned with each release",
    "studio": "Prototype reviews happen every Thursday",
}
_FOOTER_NOTES: Mapping[CamouflageArchetype, str] = {
    "login": "Need help? Contact your workspace administrator.",
    "status": "Scheduled maintenance is announced 72 hours in advance.",
    "docs": "Found an error? Open an issue against the documentation repository.",
    "studio": "Assets are licensed for internal use only.",
}

_CSS = """\
:root {
  --accent: @ACCENT@;
  --radius: @RADIUS@;
  --tint: @TINT@;
  --ink: #16202c;
  --muted: #5b6b7c;
  --line: #dfe6ee;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--tint);
  color: var(--ink);
  font-family: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.6;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
h1, h2 { line-height: 1.25; margin: 0 0 0.5rem; }
p { margin: 0 0 0.75rem; }
code { font-family: "SFMono-Regular", Consolas, monospace; font-size: 0.9em; }
.shell { width: min(1040px, 92vw); margin: 0 auto; }
.topbar { border-bottom: 1px solid var(--line); background: #fff; }
.topbar-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1.5rem;
  padding: 0.9rem 0;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.55rem;
  font-weight: 600;
  color: var(--ink);
}
.brand-mark {
  width: 1.35rem;
  height: 1.35rem;
  border-radius: var(--radius);
  background: var(--accent);
  display: inline-block;
}
.nav { display: flex; gap: 1.1rem; font-size: 0.92rem; }
.nav a { color: var(--muted); }
.main-stack { display: grid; gap: 1.4rem; padding: 2rem 0 3rem; }
.card {
  background: #fff;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 1.4rem;
}
.subcard { border: 1px dashed var(--line); border-radius: var(--radius); padding: 1rem; }
.hero { display: grid; gap: 0.6rem; padding: 1.2rem 0; }
.hero-compact { display: grid; gap: 0.5rem; }
.eyebrow {
  text-transform: uppercase;
  letter-spacing: 0.12em;
  font-size: 0.72rem;
  color: var(--muted);
}
.subtitle { color: var(--muted); font-size: 1rem; }
.meta-line { color: var(--muted); font-size: 0.88rem; }
.muted { color: var(--muted); }
.grid-2 { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
.grid-3 { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); }
.bullet-list { margin: 0; padding-left: 1.1rem; }
.bullet-list li { margin-bottom: 0.4rem; }
.btn-primary, .btn-secondary {
  display: inline-flex; align-items: center; justify-content: center;
  border-radius: var(--radius); padding: 0.6rem 1.1rem; font-weight: 600;
  border: 1px solid transparent; cursor: pointer; font-size: 0.95rem;
}
.btn-primary { background: var(--accent); color: #fff; }
.btn-secondary { background: #fff; color: var(--ink); border-color: var(--line); }
.btn-inline { margin-right: 0.5rem; }
.action-row { display: flex; flex-wrap: wrap; gap: 0.6rem; }
.text-link { font-weight: 600; }
.table-wrap { overflow-x: auto; }
.meta-table { width: 100%; border-collapse: collapse; }
.meta-table th, .meta-table td {
  text-align: left;
  padding: 0.5rem 0.4rem;
  border-bottom: 1px solid var(--line);
}
.status-banner {
  display: flex;
  gap: 0.8rem;
  align-items: flex-start;
  background: #fff;
  border: 1px solid var(--line);
  border-left: 4px solid var(--accent);
  border-radius: var(--radius);
  padding: 1rem;
}
.dot {
  width: 0.65rem;
  height: 0.65rem;
  border-radius: 999px;
  display: inline-block;
  margin-top: 0.45rem;
}
.dot-ok { background: #16a34a; }
.badge {
  border-radius: 999px;
  padding: 0.16rem 0.6rem;
  font-size: 0.78rem;
  border: 1px solid var(--line);
}
.badge-ok { color: #15803d; border-color: #bbf7d0; background: #f0fdf4; }
.badge-neutral { color: var(--muted); background: #f8fafc; }
.section-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 0.8rem;
}
.service-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.9rem; }
.service-row {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
  border-bottom: 1px solid var(--line);
  padding-bottom: 0.8rem;
}
.service-row:last-child { border-bottom: 0; padding-bottom: 0; }
.service-meta { display: flex; align-items: center; gap: 0.8rem; white-space: nowrap; }
.row-desc { margin: 0; color: var(--muted); font-size: 0.88rem; }
.uptime-bars { display: flex; gap: 2px; align-items: flex-end; height: 3.2rem; }
.uptime-seg { flex: 1; background: var(--accent); opacity: 0.75; border-radius: 2px; height: 100%; }
.uptime-axis {
  display: flex;
  justify-content: space-between;
  font-size: 0.75rem;
  color: var(--muted);
  margin-top: 0.35rem;
}
.uptime-pct { font-variant-numeric: tabular-nums; }
.log-list { display: grid; gap: 0.6rem; list-style: none; margin: 0; padding: 0; }
.log-item { display: grid; gap: 0.25rem; border-left: 2px solid var(--line); padding-left: 0.8rem; }
.log-time { color: var(--muted); font-size: 0.82rem; white-space: nowrap; }
.log-head { font-weight: 600; }
.metrics { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }
.metric {
  background: #fff;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 1rem;
}
.metric-label {
  font-size: 0.78rem;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.08em;
}
.metric-value { font-size: 1.6rem; font-weight: 700; }
.principles { display: grid; gap: 0.8rem; }
.cta-box { border-left: 4px solid var(--accent); }
.version-pill {
  border-radius: 999px;
  background: #eef2ff;
  color: #3730a3;
  padding: 0.15rem 0.65rem;
  font-size: 0.8rem;
}
.doc-card { display: grid; gap: 0.4rem; }
.doc-section { display: grid; gap: 0.6rem; }
.site-footer { border-top: 1px solid var(--line); background: #fff; }
.footer-inner { padding: 1.1rem 0; font-size: 0.85rem; color: var(--muted); }
.page-auth { display: grid; place-items: center; min-height: 100vh; padding: 2rem 1rem; }
.auth-wrap { width: min(460px, 100%); display: grid; gap: 1rem; }
.card.auth-card { padding: 1.8rem; display: grid; gap: 1.1rem; }
.auth-header { display: grid; gap: 0.5rem; }
.brand-row { display: flex; align-items: center; gap: 0.55rem; flex-wrap: wrap; }
.brand-name { font-weight: 600; }
.domain-pill {
  margin-left: auto;
  border-radius: 999px;
  border: 1px solid var(--line);
  padding: 0.1rem 0.55rem;
  font-size: 0.78rem;
  color: var(--muted);
}
.auth-form { display: grid; gap: 0.9rem; }
.field { display: grid; gap: 0.3rem; }
.field label { font-size: 0.85rem; font-weight: 600; }
.field input {
  border: 1px solid var(--line); border-radius: var(--radius);
  padding: 0.6rem 0.75rem; font-size: 0.95rem; width: 100%;
}
.field input:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
.alert { border-radius: var(--radius); padding: 0.6rem 0.75rem; font-size: 0.88rem; }
.alert-error { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
.auth-hint { color: var(--muted); font-size: 0.85rem; margin: 0; }
.auth-footer { text-align: center; color: var(--muted); font-size: 0.8rem; }
@media (max-width: 640px) {
  .nav { display: none; }
  .service-row { flex-direction: column; }
  .service-meta { white-space: normal; }
}
"""

_AUTH_JS = """\
(function () {
  "use strict";
  var form = document.getElementById("auth-form");
  var status = document.getElementById("auth-status");
  var submit = document.getElementById("auth-submit");
  if (!form || !status || !submit) {
    return;
  }
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    status.hidden = true;
    submit.disabled = true;
    submit.textContent = "Signing in…";
    fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: form.elements.email.value,
        password: form.elements.password.value
      })
    })
      .catch(function () {
        return { ok: false };
      })
      .then(function () {
        status.textContent = "Invalid email or password";
        status.hidden = false;
        submit.disabled = false;
        submit.textContent = "Sign in";
      });
  });
})();
"""

_FAVICON = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="@BRAND@">
  <rect width="64" height="64" rx="@RADIUS_PX@" fill="@ACCENT@"/>
  <text x="32" y="42" text-anchor="middle" font-family="Inter, Arial, sans-serif"
        font-size="32" font-weight="600" fill="#ffffff">@INITIAL@</text>
</svg>
"""


@dataclass(frozen=True)
class CamouflageSiteBundle:
    """A rendered camouflage site plus the managed-file manifest."""

    archetype: CamouflageArchetype
    files: Mapping[str, bytes]
    managed_manifest_json: bytes


def render_camouflage_site(
    *,
    domain: str,
    archetype: CamouflageArchetype,
    html_template: str,
    seed: int,
    year: int = 2026,
) -> CamouflageSiteBundle:
    """Render a seeded camouflage site variant with its managed-file manifest."""
    domain = validate_fqdn(domain, field_name="domain")
    rng = random.Random(seed)
    brand = html.escape(rng.choice(_BRANDS), quote=True)
    accent = rng.choice(_ACCENTS)
    radius = rng.choice(_RADII)
    tint = rng.choice(_TINTS)
    title, subtitle = rng.choice(_COPY[archetype])
    replacements = {
        "__BRAND__": brand,
        "__DOMAIN__": html.escape(domain, quote=True),
        "__TITLE__": title,
        "__SUBTITLE__": subtitle,
        "__TAGLINE__": _TAGLINES[archetype],
        "__FOOTER_NOTE__": _FOOTER_NOTES[archetype],
        "__CONTACT_EMAIL__": html.escape(f"support@{domain}", quote=True),
        "__YEAR__": str(year),
        "__BUILD_ID__": f"{rng.randrange(16**6):06X}",
    }
    page = html_template
    for placeholder, value in replacements.items():
        page = page.replace(placeholder, value)
    if _PLACEHOLDER_RE.search(page):
        raise ConfigError(f"伪装站模板残留未替换的占位符：{archetype}")
    css = _asset(_CSS, {"@ACCENT@": accent, "@RADIUS@": radius, "@TINT@": tint})
    favicon = _asset(
        _FAVICON,
        {
            "@BRAND@": brand,
            "@ACCENT@": accent,
            "@RADIUS_PX@": radius.removesuffix("px"),
            "@INITIAL@": brand[:1],
        },
    )
    files: dict[str, bytes] = {
        "index.html": page.encode("utf-8"),
        "assets/site.css": css.encode("utf-8"),
        "favicon.svg": favicon.encode("utf-8"),
    }
    if archetype == "login":
        files["assets/auth.js"] = _AUTH_JS.encode("utf-8")
        files["login/index.html"] = page.encode("utf-8")
    manifest = {
        "schema_version": 1,
        "archetype": archetype,
        "files": [
            {"path": path, "sha256": hashlib.sha256(files[path]).hexdigest()}
            for path in sorted(files)
        ],
    }
    manifest_json = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    return CamouflageSiteBundle(
        archetype=archetype,
        files=MappingProxyType(files),
        managed_manifest_json=manifest_json,
    )


def _asset(template: str, values: Mapping[str, str]) -> str:
    """Fill the ``@NAME@`` placeholders of one static asset template."""
    for token, value in values.items():
        template = template.replace(token, value)
    return template
