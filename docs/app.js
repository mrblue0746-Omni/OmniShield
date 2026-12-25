/* OmniShield GitHub Pages — Theme Toggle, Interactive SNI Split Preview & Release Fetcher */
(() => {
  "use strict";

  const REPO = "mrblue0746-Omni/OmniShield";
  const RELEASE_API = `https://api.github.com/repos/${REPO}/releases/latest`;
  const FALLBACK_RELEASE = {
    version: "v1.0.1",
    url: `https://github.com/${REPO}/releases/latest`,
    pageUrl: `https://github.com/${REPO}/releases`,
    date: "Dec 25, 2026"
  };

  /* Theme toggle */
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const setTheme = (mode) => {
    root.setAttribute("data-theme", mode);
    try { localStorage.setItem("omnishield-theme", mode); } catch (_) {}
    if (themeBtn) {
      themeBtn.setAttribute("aria-label", mode === "light" ? "Switch to dark theme" : "Switch to light theme");
      themeBtn.textContent = mode === "light" ? "☾" : "☀";
    }
  };
  let savedTheme = "dark";
  try {
    const val = localStorage.getItem("omnishield-theme");
    if (val === "light" || val === "dark") savedTheme = val;
  } catch (_) {}
  setTheme(savedTheme);
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      setTheme(root.getAttribute("data-theme") === "light" ? "dark" : "light");
    });
  }

  /* Interactive SNI Record Split preview */
  const hostInput = document.getElementById("sni-preview-input");
  const part1El = document.getElementById("sni-part-1");
  const part2El = document.getElementById("sni-part-2");
  const httpEl = document.getElementById("http-host-preview");
  const updatePreview = () => {
    if (!hostInput || !part1El || !part2El || !httpEl) return;
    const host = (hostInput.value || "example.org").trim().replace(/\s+/g, "");
    const mid = Math.max(1, Math.floor(host.length / 2));
    part1El.textContent = `TLS Record 1: ...${host.slice(0, mid)}`;
    part2El.textContent = `TLS Record 2: ${host.slice(mid)}...`;
    httpEl.textContent = `hOsT: ${host}`;
  };
  if (hostInput) {
    hostInput.addEventListener("input", updatePreview);
    updatePreview();
  }

  /* Fetch latest GitHub release metadata */
  const applyRelease = (info) => {
    document.querySelectorAll("[data-release-version]").forEach((el) => { el.textContent = info.version; });
    document.querySelectorAll("[data-release-date]").forEach((el) => { el.textContent = info.date; });
    document.querySelectorAll("[data-download-apk]").forEach((el) => { el.href = info.url; });
    document.querySelectorAll("[data-release-page]").forEach((el) => { el.href = info.pageUrl; });
  };
  applyRelease(FALLBACK_RELEASE);

  fetch(RELEASE_API, { headers: { Accept: "application/vnd.github+json" } })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data || !Array.isArray(data.assets)) return;
      const apk = data.assets.find((a) => a.name === "OmniShield.apk");
      if (!apk) return;
      const dateStr = data.published_at
        ? new Date(data.published_at).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
        : FALLBACK_RELEASE.date;
      applyRelease({
        version: data.tag_name || FALLBACK_RELEASE.version,
        url: apk.browser_download_url,
        pageUrl: data.html_url || FALLBACK_RELEASE.pageUrl,
        date: dateStr
      });
    })
    .catch(() => {});
})();
