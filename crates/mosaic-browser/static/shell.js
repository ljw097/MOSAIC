// MOSAIC 브라우저 셸. 이 스크립트만 우리 것이다. 사이트 내용은 스크립트가 꺼진 샌드박스 iframe 안에서 렌더링된다.
"use strict";
(() => {
  const P = location.pathname.replace(/\/+$/, "");          // "/<token>"
  const $ = (id) => document.getElementById(id);
  const tabsEl = $("tabs"), framesEl = $("frames"), addr = $("addr"), chip = $("chip"), progress = $("progress");
  const pop = $("popover"), drawer = $("drawer");

  // ------------------------------------------------------------------ 언어 (기본 영어)
  const DICT = window.MOSAIC_I18N || { en: {} };
  let lang = (document.documentElement.dataset.lang in DICT) ? document.documentElement.dataset.lang : "en";
  function T(key, vars) {
    let v = (DICT[lang] && DICT[lang][key]) ?? DICT.en[key] ?? key;
    if (vars && typeof v === "string") v = v.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? vars[k] : ""));
    return v;
  }
  function applyI18n(root = document) {
    document.documentElement.lang = lang;
    root.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = T(el.dataset.i18n); });
    root.querySelectorAll("[data-i18n-title]").forEach((el) => { el.title = T(el.dataset.i18nTitle); });
    root.querySelectorAll("[data-i18n-aria]").forEach((el) => el.setAttribute("aria-label", T(el.dataset.i18nAria)));
    root.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = T(el.dataset.i18nPh); });
  }
  applyI18n();
  let tabs = [], active = null, status = null, seq = 0;

  // ------------------------------------------------------------------ 아이콘
  const ICON = {
    gem: '<svg viewBox="0 0 16 16"><path d="M8 1.5l6.5 6.5L8 14.5 1.5 8z" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M8 5.2L10.8 8 8 10.8 5.2 8z" fill="currentColor"/></svg>',
    lock: '<svg viewBox="0 0 16 16"><rect x="3" y="7" width="10" height="7" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>',
    warn: '<svg viewBox="0 0 16 16"><path d="M8 2l6.5 11.5h-13z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M8 6.5v3.2M8 11.6v.1" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>',
    search: '<svg viewBox="0 0 16 16"><circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.5 10.5L14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
    arrow: '<svg viewBox="0 0 16 16"><path d="M3 8h9M8.5 4.5L12 8l-3.5 3.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    clock: '<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 5v3.2l2 1.3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    x: '<svg viewBox="0 0 16 16" width="12" height="12"><path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  };

  // ------------------------------------------------------------------ URL 분류
  const endpoints = () => new Set((status && status.endpoints) || []);
  function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } }
  function kindOf(u) {
    if (!u) return "start";
    const h = hostOf(u);
    if (h.endsWith(".mosaic")) return "mosaic";
    if (endpoints().has(h)) return "endpoint";
    if (u.startsWith("https://")) return "https";
    return "http";
  }
  const KIND_ICON = { start: ICON.search, mosaic: ICON.gem, endpoint: ICON.gem, https: ICON.lock, http: ICON.warn };
  const kindMeta = (k) => ({
    icon: KIND_ICON[k],
    label: k === "start" ? "" : T(`kind.${k}.label`),
    title: k === "start" ? T("kind.start") : T(`kind.${k}.title`),
  });

  function normalize(input) {
    input = input.trim();
    if (!input) return null;
    if (/^https?:\/\//i.test(input)) return input;
    const host = input.split("/")[0].split(":")[0].toLowerCase();
    const looksLikeHost = !/\s/.test(input) && (host.includes(".") || host === "localhost");
    if (!looksLikeHost) {
      // JS 없이 동작하는 검색. 검색어는 출구까지 TLS로 보호되고, 검색엔진은 출구 IP만 본다
      return "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(input);
    }
    return (host.endsWith(".mosaic") || endpoints().has(host) ? "http://" : "https://") + input;
  }
  const viewURL = (u) => P + "/view?u=" + encodeURIComponent(u);

  function realURL(frame) {
    try {
      const l = frame.contentWindow.location;
      if (l.pathname === P + "/view") return new URLSearchParams(l.search).get("u") || "";
      if (l.pathname === P + "/start") return "";
      return "";
    } catch { return ""; }
  }

  // ------------------------------------------------------------------ 탭
  function newTab(url, activate = true) {
    const t = { id: ++seq, url: url || "", title: T("tab.new"), loading: false };
    t.frame = document.createElement("iframe");
    // allow-scripts는 절대 주지 않는다. same-origin은 주소·제목 동기화용 (스크립트가 없으니 안전)
    // 팝업 권한도 주지 않는다: 새 창은 셸이 MOSAIC 탭으로 연다
    t.frame.setAttribute("sandbox", "allow-same-origin allow-forms");
    t.frame.setAttribute("referrerpolicy", "no-referrer");
    t.frame.title = T("tab.content");
    t.frame.addEventListener("load", () => onLoad(t));
    framesEl.appendChild(t.frame);

    t.el = document.createElement("div");
    t.el.className = "tab";
    t.el.setAttribute("role", "tab");
    t.el.innerHTML = '<span class="ico"></span><span class="title"></span><button class="close" aria-label="' + T("tab.close") + '">' + ICON.x + "</button>";
    t.el.addEventListener("mousedown", (e) => { if (e.button === 0 && !e.target.closest(".close")) select(t); });
    t.el.addEventListener("auxclick", (e) => { if (e.button === 1) closeTab(t); });
    t.el.querySelector(".close").addEventListener("click", (e) => { e.stopPropagation(); closeTab(t); });
    tabsEl.appendChild(t.el);
    tabs.push(t);
    go(t, url);
    if (activate) select(t);
    renderTab(t);
    return t;
  }

  const closed = [];          // 닫은 탭 (Ctrl+Shift+T). 메모리에만
  function closeTab(t) {
    const i = tabs.indexOf(t);
    if (i < 0) return;
    if (t.url) { closed.push(t.url); if (closed.length > 20) closed.shift(); }
    tabs.splice(i, 1);
    t.el.remove();
    t.frame.remove();
    if (!tabs.length) { newTab(""); return; }
    if (active === t) select(tabs[Math.min(i, tabs.length - 1)]);
  }

  function select(t) {
    active = t;
    for (const x of tabs) {
      x.el.classList.toggle("active", x === t);
      x.frame.classList.toggle("active", x === t);
    }
    addr.value = t.url;            // 탭을 바꾸면 주소창은 항상 그 탭의 주소
    if (document.activeElement === addr && t.url) addr.blur();
    syncChrome();
    closePop();
  }

  function go(t, url) {
    t.url = url || "";
    t.blocked = {};
    t.guarded = 0;
    t.loading = true;
    t.ready = false;
    t.frame.src = url ? viewURL(url) : P + "/start";
    renderTab(t);
    if (t === active) syncChrome();
  }

  // ------------------------------------------------------------------ 탐색 가드 (정화기 뒤의 두 번째 방어선)
  // 페이지 안의 링크·폼은 모두 이 프록시 경로(/token/…)여야 한다. 그 밖으로 가는 이동은 믹스넷을 거치지 않는
  // 직접 연결(=실제 IP 노출)이므로, 셸이 클릭·제출 단계에서 막는다. 페이지 스크립트는 꺼져 있어 이 감시를 못 끈다.
  function proxied(href) {
    try {
      const u = new URL(href, location.href);
      return u.origin === location.origin && u.pathname.startsWith(P + "/");
    } catch { return false; }
  }
  function targetOf(href) {
    try {
      const u = new URL(href, location.href);
      if (u.pathname === P + "/view") return u.searchParams.get("u") || "";
    } catch { /* */ }
    return "";
  }
  function blockNav(t, what) {
    t.guarded = (t.guarded || 0) + 1;
    toast(T("guard.toast", { what: T(what) }));
    renderTab(t);
    if (t === active) syncChrome();
  }

  function hookDocument(t) {
    let d;
    try { d = t.frame.contentDocument; } catch { return; }
    if (!d || d.__mosaic) return;
    d.__mosaic = true;
    const meta = d.querySelectorAll('meta[name="mosaic-blocked"]');
    t.blocked = {};
    if (meta.length) {
      for (const kv of (meta[meta.length - 1].content || "").split(";")) {
        const [k, v] = kv.split("=");
        if (k) t.blocked[k] = Number(v) || 0;
      }
    }
    const linkOf = (e) => e.target && e.target.closest ? e.target.closest("a[href], area[href]") : null;
    const onClick = (e) => {
      const a = linkOf(e);
      if (!a) return;
      const href = a.getAttribute("href") || "";
      if (href.startsWith("#")) return;
      if (!proxied(a.href)) { e.preventDefault(); e.stopPropagation(); blockNav(t, "guard.link"); return; }
      const dest = targetOf(a.href);
      if (dest && (e.button === 1 || e.ctrlKey || e.metaKey)) {    // 새 탭(백그라운드)
        e.preventDefault(); e.stopPropagation();
        newTab(dest, e.shiftKey);
        toast(T("toast.bgtab"));
      }
    };
    d.addEventListener("click", onClick, true);
    d.addEventListener("auxclick", onClick, true);
    d.addEventListener("submit", (e) => {
      const f = e.target;
      const action = (e.submitter && e.submitter.formAction) || f.action;
      if (!proxied(action)) { e.preventDefault(); e.stopPropagation(); blockNav(t, "guard.form"); }
    }, true);
    d.addEventListener("mouseover", (e) => {
      const a = linkOf(e);
      if (!a || t !== active) return;
      const dest = targetOf(a.href);
      showStatus(dest || (proxied(a.href) ? "" : T("guard.status", { url: a.href })));
    }, true);
    d.addEventListener("mouseout", (e) => { if (linkOf(e)) showStatus(""); }, true);
    d.addEventListener("keydown", onKey, true);          // 페이지에 초점이 있어도 단축키가 동작하게
    renderTab(t);
    if (t === active) syncChrome();
  }

  const statusEl = $("status");
  function showStatus(text) {
    statusEl.textContent = text;
    statusEl.classList.toggle("show", !!text);
  }

  function onLoad(t) {
    if (!t.el) return;                         // iframe를 붙이는 순간 발생하는 about:blank 로드
    try {
      if (t.frame.contentWindow.location.href === "about:blank") return;
    } catch {
      // 프레임이 우리 출처를 벗어났다 = 어떤 경로로든 직접 연결이 일어났다. 즉시 되돌리고 알린다.
      t.frame.src = P + "/blocked";
      blockNav(t, "guard.nav");
      return;
    }
    t.loading = false;
    t.url = realURL(t.frame);
    let title = "";
    try { title = t.frame.contentDocument.title; } catch { /* */ }
    t.title = title || (t.url ? hostOf(t.url) : T("tab.new"));
    // iframe 안의 링크 클릭으로 시작되는 탐색도 진행 막대에 반영
    try {
      t.frame.contentWindow.addEventListener("beforeunload", () => {
        t.loading = true; t.ready = false; renderTab(t); if (t === active) syncChrome();
      });
    } catch { /* */ }
    hookDocument(t);
    remember(t);
    renderTab(t);
    if (t === active) syncChrome();
  }

  function renderTab(t) {
    if (!t.el) return;
    const k = kindOf(t.url);
    const ico = t.el.firstElementChild;
    if (t.loading && !t.ready) {
      ico.className = "spin";
      ico.textContent = "";
    } else {
      ico.className = "ico " + k;
      ico.textContent = k === "start" ? "◇" : (hostOf(t.url)[0] || "?").toUpperCase();
    }
    t.el.querySelector(".title").textContent = t.loading && !t.title ? T("tab.loading") : t.title;
    t.el.title = t.title + (t.url ? "\n" + t.url : "");
  }

  function blockedTotal(t) {
    if (!t) return 0;
    return Object.values(t.blocked || {}).reduce((a, b) => a + b, 0) + (t.guarded || 0);
  }

  function syncChrome() {
    if (!active) return;
    if (document.activeElement !== addr) addr.value = active.url;
    const k = kindOf(active.url);
    const meta = kindMeta(k);
    chip.className = "chip " + k;
    const n = blockedTotal(active);
    chip.innerHTML = meta.icon + (meta.label ? '<span class="txt">' + meta.label + "</span>" : "") +
      (n ? `<span class="count" title="${T("chip.blocked")}">${n > 99 ? "99+" : n}</span>` : "");
    chip.title = meta.title + " — " + T("chip.hint");
    document.title = (active.title && active.url ? active.title + " — " : "") + "MOSAIC";
    progress.className = "progress " + (active.loading ? "loading" : "done");
    try {
      $("back").disabled = false;
    } catch { /* */ }
  }

  // 문서가 파싱되면(이미지 로딩 전) 바로 제목과 주소를 반영한다
  setInterval(() => {
    for (const t of tabs) {
      if (!t.loading) continue;
      try {
        const d = t.frame.contentDocument;
        if (!d || d.readyState === "loading" || t.frame.contentWindow.location.href === "about:blank") continue;
        const u = realURL(t.frame), title = d.title;
        if (!t.ready) { t.ready = true; hookDocument(t); renderTab(t); }   // 문서 준비 완료: 탭 스피너는 멈추고 진행 막대만 이미지를 기다린다
        if ((title && title !== t.title) || u !== t.url) {
          t.url = u;
          t.title = title || (u ? hostOf(u) : T("tab.new"));
          renderTab(t);
          if (t === active) syncChrome();
        }
      } catch { /* */ }
    }
  }, 250);

  // ------------------------------------------------------------------ 방문 기록 (메모리에만, 새 신원이면 지움)
  let history = [];
  function remember(t) {
    if (!t.url) return;
    history = history.filter((h) => h.url !== t.url);
    history.unshift({ url: t.url, title: t.title || hostOf(t.url) });
    if (history.length > 200) history.length = 200;
  }

  // ------------------------------------------------------------------ 주소창 제안
  const sug = $("suggest");
  let sugItems = [], sugIdx = -1;
  function renderSuggest() {
    const q = addr.value.trim().toLowerCase();
    if (!q || document.activeElement !== addr) { sug.classList.remove("open"); sugItems = []; return; }
    const target = normalize(addr.value);
    const isSearch = target && target.startsWith("https://html.duckduckgo.com/");
    sugItems = [{ url: target, title: isSearch ? T("sug.search", { q: addr.value.trim() }) : target, kind: isSearch ? "search" : "go" }];
    for (const h of history) {
      if (sugItems.length >= 7) break;
      if (h.url !== target && (h.url.toLowerCase().includes(q) || h.title.toLowerCase().includes(q))) {
        sugItems.push({ url: h.url, title: h.title, kind: "hist" });
      }
    }
    sugIdx = 0;
    const ico = { search: ICON.search, go: ICON.arrow, hist: ICON.clock };
    sug.innerHTML = sugItems.map((it, i) =>
      `<div class="item${i === sugIdx ? " sel" : ""}" data-i="${i}">${ico[it.kind]}<span class="t">${esc(it.title)}</span>` +
      (it.kind === "hist" ? `<span class="u">${esc(it.url)}</span>` : "") + `<span class="k ${kindOf(it.url)}">${esc(kindMeta(kindOf(it.url)).label || "MOSAIC")}</span></div>`).join("");
    sug.classList.add("open");
  }
  function pickSuggest(i) {
    const it = sugItems[i];
    if (!it || !active) return;
    sug.classList.remove("open");
    go(active, it.url);
    addr.blur();
    active.frame.focus();
  }
  sug.addEventListener("mousedown", (e) => {
    const el = e.target.closest(".item");
    if (el) { e.preventDefault(); pickSuggest(Number(el.dataset.i)); }
  });

  // ------------------------------------------------------------------ 탐색
  $("omnibox").addEventListener("submit", (e) => {
    e.preventDefault();
    if (sug.classList.contains("open") && sugIdx > 0) return pickSuggest(sugIdx);
    sug.classList.remove("open");
    const u = normalize(addr.value);
    if (u && active) { go(active, u); addr.blur(); active.frame.focus(); }
  });
  addr.addEventListener("focus", () => addr.select());
  addr.addEventListener("input", renderSuggest);
  addr.addEventListener("blur", () => setTimeout(() => sug.classList.remove("open"), 120));
  addr.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { sug.classList.remove("open"); addr.value = active.url; addr.blur(); return; }
    if (!sug.classList.contains("open") || !sugItems.length) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      sugIdx = (sugIdx + (e.key === "ArrowDown" ? 1 : -1) + sugItems.length) % sugItems.length;
      sug.querySelectorAll(".item").forEach((el, i) => el.classList.toggle("sel", i === sugIdx));
      addr.value = sugItems[sugIdx].kind === "search" ? addr.value : sugItems[sugIdx].url;
    }
  });
  $("back").addEventListener("click", () => { try { active.frame.contentWindow.history.back(); } catch { /* */ } });
  $("fwd").addEventListener("click", () => { try { active.frame.contentWindow.history.forward(); } catch { /* */ } });
  $("reload").addEventListener("click", () => {
    active.loading = true; renderTab(active); syncChrome();
    try { active.frame.contentWindow.location.reload(); } catch { go(active, active.url); }
  });
  $("newtab").addEventListener("click", () => { newTab(""); addr.focus(); });

  const typing = (el) => el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);
  function cycleTab(dir) {
    const i = tabs.indexOf(active);
    select(tabs[(i + dir + tabs.length) % tabs.length]);
  }
  function onKey(e) {
    const mod = e.ctrlKey || e.metaKey;
    const k = e.key.toLowerCase();
    if (mod && e.shiftKey && k === "t") {
      e.preventDefault();
      const u = closed.pop();
      if (u) { newTab(u); toast(T("toast.reopened")); }
    }
    else if (mod && k === "t") { e.preventDefault(); newTab(""); addr.focus(); }
    else if (mod && (e.key === "PageDown" || (k === "tab" && !e.shiftKey))) { e.preventDefault(); cycleTab(1); }
    else if (mod && (e.key === "PageUp" || (k === "tab" && e.shiftKey))) { e.preventDefault(); cycleTab(-1); }
    else if (e.key === "?" && !mod && !typing(e.target) && !typing(document.activeElement)) { e.preventDefault(); openSheet("shortcuts"); }
    else if (mod && e.key.toLowerCase() === "w") { e.preventDefault(); closeTab(active); }
    else if (mod && e.key.toLowerCase() === "l") { e.preventDefault(); addr.focus(); }
    else if (mod && e.key.toLowerCase() === "r") { e.preventDefault(); $("reload").click(); }
    else if (e.altKey && e.key === "ArrowLeft") $("back").click();
    else if (e.altKey && e.key === "ArrowRight") $("fwd").click();
    else if (e.key === "Escape") { closePop(); closeMenu(); closeSheet(); }
  }
  document.addEventListener("keydown", onKey);

  // ------------------------------------------------------------------ 새 신원
  const toast = (msg) => {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._h);
    toast._h = setTimeout(() => t.classList.remove("show"), 2400);
  };
  $("newid").addEventListener("click", async () => {
    try {
      await fetch(P + "/api/newid", { method: "POST" });
      history = [];
      toast(T("toast.newid"));
      for (const t of tabs) if (t.url) go(t, t.url);
    } catch { toast(T("toast.failed")); }
  });

  // ------------------------------------------------------------------ 경로 팝오버
  function closePop() { pop.classList.remove("open"); }
  chip.addEventListener("click", (e) => {
    e.stopPropagation();
    if (pop.classList.contains("open")) return closePop();
    renderPop();
    const r = chip.getBoundingClientRect();
    pop.style.left = Math.max(12, Math.min(r.left, innerWidth - pop.offsetWidth - 12)) + "px";
    pop.style.top = r.bottom + 10 + "px";
    pop.classList.add("open");
  });
  document.addEventListener("click", (e) => { if (!pop.contains(e.target)) closePop(); });

  const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  function routeSVG(kind, host) {
    // 마름모: 나 → 경로 3개 → (출구로 합쳐짐 | 서버/서비스에서 합쳐짐)
    const W = 520, H = 170, ink = css("--ink"), ink3 = css("--ink-3"), line = css("--line"),
          acc = css("--accent"), warn = css("--warn"), surf = css("--surface"), soft = css("--chrome-2");
    const rows = [38, 85, 132], cx0 = 30, cxN = W - 34;
    const cols = kind === "https" || kind === "http"
      ? ["G", "L1", "L2", "L3"] : kind === "mosaic" ? ["G", "L1", "L2", "L3", "Gₛ"] : ["G", "L1", "L2", "L3", "X"];
    const merge = kind === "https" || kind === "http";
    const x0 = 78, x1 = merge ? 360 : 420, step = (x1 - x0) / (cols.length - 1);
    const stroke = kind === "http" ? warn : acc;
    let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${T("route.aria")}">`;
    // 선
    for (const y of rows) {
      s += `<path d="M${cx0 + 16} 85 L${x0 - 18} ${y} H${x1 + 18}" fill="none" stroke="${stroke}" stroke-width="2" opacity=".85"/>`;
      if (merge) s += `<path d="M${x1 + 18} ${y} L${420} 85" fill="none" stroke="${stroke}" stroke-width="2" opacity=".85"/>`;
      else s += `<path d="M${x1 + 18} ${y} L${cxN - 18} 85" fill="none" stroke="${stroke}" stroke-width="2" opacity=".85"/>`;
    }
    if (merge) s += `<path d="M444 85 H${cxN - 18}" fill="none" stroke="${stroke}" stroke-width="2" stroke-dasharray="${kind === "http" ? "0" : "5 4"}"/>`;
    // 노드
    rows.forEach((y, r) => cols.forEach((c, i) => {
      const x = x0 + i * step;
      s += `<rect x="${x - 17}" y="${y - 12}" width="34" height="24" rx="6" fill="${soft}" stroke="${line}"/>` +
           `<text x="${x}" y="${y + 4}" text-anchor="middle" font-size="11" font-weight="600" fill="${ink}">${c}</text>`;
    }));
    if (merge) {
      s += `<rect x="404" y="71" width="40" height="28" rx="7" fill="${kind === "http" ? css("--warn-soft") : soft}" stroke="${kind === "http" ? warn : line}"/>` +
           `<text x="424" y="89" text-anchor="middle" font-size="11" font-weight="700" fill="${kind === "http" ? warn : ink}">${T("route.exit")}</text>`;
    }
    const circ = (x, label, sub, hi, anchor) =>
      `<circle cx="${x}" cy="85" r="22" fill="${hi ? css("--accent-soft") : surf}" stroke="${hi ? acc : line}" stroke-width="1.6"/>` +
      `<text x="${x}" y="89" text-anchor="middle" font-size="11" font-weight="700" fill="${ink}">${label}</text>` +
      `<text x="${anchor === "end" ? W - 2 : anchor === "start" ? 2 : x}" y="${H - 6}" text-anchor="${anchor || "middle"}" font-size="10" fill="${ink3}">${sub}</text>`;
    s += circ(cx0 + 4, T("route.me"), T("route.split"), true, "start");
    const dest = kind === "mosaic" ? T("route.service") : T("route.server");
    s += circ(cxN, dest, merge ? T("route.exitconnects") : T("route.reassemble"), !merge, "end");
    s += `<text x="${x0}" y="14" font-size="10" fill="${ink3}">${T("route.gateways")}</text>` +
         `<text x="${x0 + step * 2}" y="14" text-anchor="middle" font-size="10" fill="${ink3}">${T("route.mixes")}</text>`;
    if (!merge) s += `<text x="${x1}" y="14" text-anchor="middle" font-size="10" fill="${ink3}">${kind === "mosaic" ? T("route.svcgw") : T("route.exits")}</text>`;
    return s + "</svg>";
  }


  function blockedHTML(t) {
    if (!t || !t.url) return "";
    const rows = Object.entries(t.blocked || {}).filter(([, v]) => v > 0)
      .map(([k, v]) => `<li><span>${esc(T("blk." + k))}</span><b>${v}</b></li>`);
    if (t.guarded) rows.push(`<li class="warn"><span>${esc(T("blk.guarded"))}</span><b>${t.guarded}</b></li>`);
    if (!rows.length) return `<div class="blocked none">${esc(T("blk.none"))}</div>`;
    return `<div class="blocked"><h4>${esc(T("blk.title"))}</h4><ul>${rows.join("")}</ul></div>`;
  }

  function renderPop() {
    const u = active ? active.url : "", k = kindOf(u), h = hostOf(u) || T("tab.new");
    const split = status ? status.split_forward : "k-of-n";
    const F = (cls, label, val) => [cls, T("f." + label), val.startsWith("v.") ? T(val) : val];
    const facts = {
      endpoint: [F("good", "gather", "v.server_itself"), F("good", "exitsees", "v.one_frag"),
                 F("good", "allexits", "v.only_ct"), F("good", "sender", "v.nobody")],
      mosaic:   [F("good", "exit", "v.none"), F("good", "content", "v.e2e"),
                 F("good", "svcknows", "v.not_you"), F("good", "youknow", "v.not_ip")],
      https:    [F("", "gather", "v.one_exit_nosupport"), F("good", "exitsees", "v.dest_tls"),
                 F("good", "content", "v.tls"), F("good", "sender", "v.mixing")],
      http:     [F("bad", "content", "v.plain"), F("bad", "advice", "v.use_https"),
                 F("good", "sender", "v.exit_doesnt_know"), F("", "gather", "v.one_exit")],
      start:    [F("good", "cover", "v.always"), F("good", "split", split), F("good", "link", "X25519 + ML-KEM-768"),
                 F("good", "scripts", "v.off")],
    }[k];
    const head = [T("h." + k), T("h." + k + ".sub")];
    pop.innerHTML =
      `<div class="head"><div class="badge ${k === "http" ? "http" : ""}">${kindMeta(k).icon}</div>` +
      `<div><b>${esc(head[0])}</b><span>${esc(h)} · ${esc(head[1])}</span></div></div>` +
      `<div class="route">${routeSVG(k === "start" ? "endpoint" : k, h)}</div>` +
      `<div class="facts">${facts.map(([c, b, t]) => `<div class="fact ${c}"><b>${esc(b)}</b>${esc(t)}</div>`).join("")}</div>` +
      blockedHTML(active) +
      (k === "https" || k === "http" || k === "endpoint"
        ? `<div class="pop-actions"><p class="note">${esc(k === "endpoint" ? T("pop.endpoint.note") : T("pop.site.note"))}</p>` +
          (k === "endpoint" ? "" : `<button class="pill" id="newroute">${esc(T("pop.newroute"))}</button>`) + `</div>`
        : "");
    const nr = $("newroute");
    if (nr) nr.addEventListener("click", async (e) => {
      e.stopPropagation();
      await fetch(P + "/api/newroute?host=" + encodeURIComponent(h), { method: "POST" });
      closePop();
      toast(T("toast.newroute", { host: h }));
      go(active, active.url);
    });
  }

  // ------------------------------------------------------------------ 네트워크 패널
  const toggle = $("paneltoggle");
  toggle.addEventListener("click", () => {
    const open = !drawer.classList.contains("open");
    drawer.classList.toggle("open", open);
    toggle.setAttribute("aria-pressed", String(open));
    try { localStorage.setItem("mosaic.panel", open ? "1" : "0"); } catch { /* */ }
  });
  try { if (localStorage.getItem("mosaic.panel") === "1") toggle.click(); } catch { /* */ }

  const series = [];          // [{real, cover}]
  let prev = null;
  function drawChart() {
    const c = $("chart"), g = c.getContext("2d"), w = c.width, h = c.height;
    g.clearRect(0, 0, w, h);
    const max = Math.max(10, ...series.map((p) => p.real + p.cover));
    const n = 60, dx = w / (n - 1);
    g.strokeStyle = css("--line"); g.lineWidth = 1;
    for (let i = 1; i < 4; i++) { g.beginPath(); g.moveTo(0, (h * i) / 4); g.lineTo(w, (h * i) / 4); g.stroke(); }
    const pts = series.slice(-n);
    const off = n - pts.length;
    const area = (key, color, stack) => {
      g.beginPath();
      pts.forEach((p, i) => {
        const v = stack ? p.real + p.cover : p.real;
        const x = (off + i) * dx, y = h - (v / max) * (h - 6);
        i ? g.lineTo(x, y) : g.moveTo(x, y);
      });
      g.lineTo((off + pts.length - 1) * dx, h); g.lineTo(off * dx, h); g.closePath();
      g.fillStyle = color; g.fill();
    };
    if (pts.length > 1) {
      area("total", css("--cover"), true);
      area("real", css("--accent"), false);
    }
  }

  function setRows(s) {
    const rows = [
      ["row.profile", T("lvl." + s.profile)], ["row.gateways", s.gateways.join(", ")], ["row.split_fwd", s.split_forward],
      ["row.split_reply", s.split_reply], ["row.nodes", s.nodes], ["row.streams", s.open_streams],
      ["row.endpoints", s.endpoints.length], ["row.dummies", s.stats.recv_dummy.toLocaleString()],
      ["row.clamped", (s.stats.paths_clamped || 0).toLocaleString()],
    ];
    $("rows").innerHTML = rows.map(([k, v]) => `<dt>${esc(T(k))}</dt><dd>${esc(v)}</dd>`).join("");
  }

  // 보안 수준 선택: 네트워크 패널과 설정 메뉴 두 곳에 같은 컨트롤을 그린다
  async function setLevel(name) {
    await fetch(P + "/api/profile?name=" + encodeURIComponent(name), { method: "POST" });
    status.profile = name;
    renderSeg(status);
    toast(T("toast.level", { name: T("lvl." + name) }));
  }
  function renderSeg(s) {
    const names = s.profiles || [];
    for (const seg of [$("seg"), $("menuseg")]) {
      if (seg.dataset.lang !== lang || seg.childElementCount !== names.length) {
        seg.dataset.lang = lang;
        seg.innerHTML = names.map((n) => `<button role="radio" data-p="${esc(n)}">${esc(T("lvl." + n))}</button>`).join("");
        seg.querySelectorAll("button").forEach((b) => b.addEventListener("click", (e) => { e.stopPropagation(); setLevel(b.dataset.p); }));
      }
      seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.p === s.profile)));
    }
    const info = (s.profile_info || {})[s.profile];
    $("segnote").textContent = T("lvl." + s.profile + ".d") +
      (info ? T("lvl.info", { delay: info.delay_ms, rate: info.rate, split: info.split }) : "");
  }

  // 루프 귀환 감시: 최근 20초 동안 보낸 루프(왕복 시간을 감안해 3초 전까지)가 돌아오지 않으면
  // 누군가 패킷을 지연·차단(n-1 공격 등)하고 있을 수 있다.
  const loopHist = [];
  let alerted = 0;
  function checkLoops(st) {
    const now = Date.now();
    loopHist.push({ t: now, sent: st.sent_loop, back: st.loops_back });
    while (loopHist.length && now - loopHist[0].t > 30000) loopHist.shift();
    const at = (ms) => loopHist.find((h) => now - h.t <= ms) || loopHist[0];
    const a = at(23000), b = at(3000);
    const sent = b.sent - a.sent, back = st.loops_back - at(20000).back;
    const bad = sent >= 8 && back / sent < 0.6;
    $("alert").hidden = !bad;
    $("paneltoggle").classList.toggle("alarm", bad);
    if (bad) {
      $("alert-text").textContent = T("panel.alert.text", { sent, back: Math.max(0, back) });
      if (now - alerted > 60000) { alerted = now; toast(T("toast.loops")); }
    }
  }

  async function poll() {
    try {
      const r = await fetch(P + "/api/status", { cache: "no-store" });
      status = await r.json();
      const st = status.stats;
      const cover = st.sent_cover + st.sent_loop;
      if (prev) series.push({ real: Math.max(0, st.sent_real - prev.sent_real), cover: Math.max(0, cover - prev.cover) });
      prev = { sent_real: st.sent_real, cover };
      if (series.length > 120) series.shift();
      const total = st.sent_real + cover;
      $("k-cover").textContent = total ? Math.round((cover / total) * 100) + "%" : "–";
      $("k-rtt").textContent = st.loop_rtt_ms ? Math.round(st.loop_rtt_ms) : "–";
      $("k-frag").textContent = st.messages_split ? (st.fragments_sent / st.messages_split).toFixed(1) : "–";
      $("k-loop").textContent = st.sent_loop ? Math.min(100, Math.round((st.loops_back / st.sent_loop) * 100)) + "%" : "–";
      checkLoops(st);
      $("testnet").hidden = status.network !== "testnet";
      $("fullcard").hidden = !(status.gateways_full > 0);
      $("pulse").classList.remove("off");
      setRows(status);
      renderSeg(status);
      drawChart();
      if (active) { renderTab(active); syncChrome(); }
    } catch {
      $("pulse").classList.add("off");
    }
  }
  poll();
  setInterval(poll, 1000);

  // ------------------------------------------------------------------ 설정 메뉴
  const menu = $("menu"), menubtn = $("menubtn");
  function closeMenu() { menu.classList.remove("open"); menubtn.setAttribute("aria-expanded", "false"); }
  menubtn.addEventListener("click", (e) => {
    e.stopPropagation();
    closePop();
    const open = !menu.classList.contains("open");
    menu.classList.toggle("open", open);
    menubtn.setAttribute("aria-expanded", String(open));
    renderLang();
  });
  menu.addEventListener("click", (e) => e.stopPropagation());
  document.addEventListener("click", closeMenu);
  $("m-shortcuts").addEventListener("click", () => { closeMenu(); openSheet("shortcuts"); });
  $("m-about").addEventListener("click", () => { closeMenu(); openSheet("about"); });

  // ------------------------------------------------------------------ 언어 전환
  function renderLang() {
    $("langseg").querySelectorAll("button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.l === lang)));
  }
  $("langseg").querySelectorAll("button").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.l === lang) return;
    lang = b.dataset.l;
    try { await fetch(P + "/api/lang?l=" + lang, { method: "POST" }); } catch { /* */ }
    applyI18n();
    renderLang();
    if (status) { renderSeg(status); setRows(status); }
    for (const t of tabs) {
      if (!t.url) go(t, "");                 // 새 탭 페이지는 서버가 그리므로 다시 불러온다
      else renderTab(t);
    }
    syncChrome();
    toast(T("toast.lang"));
  }));

  // ------------------------------------------------------------------ 도움말 시트 (단축키, 정보)
  const overlay = $("overlay"), sheet = $("sheet");
  function closeSheet() { overlay.hidden = true; }
  overlay.addEventListener("click", (e) => { if (e.target === overlay) closeSheet(); });
  function openSheet(which) {
    closePop();
    const kb = (keys) => keys.map((k) => `<kbd>${esc(k)}</kbd>`).join("<i>+</i>");
    let body;
    if (which === "shortcuts") {
      const rows = [
        [["Ctrl", "T"], "sc.newtab"], [["Ctrl", "W"], "sc.close"], [["Ctrl", "Shift", "T"], "sc.reopen"],
        [["Ctrl", "L"], "sc.addr"], [["Ctrl", "R"], "sc.reload"], [["Alt", "← / →"], "sc.back"],
        [["Ctrl", "PgDn / PgUp"], "sc.next"], [["Ctrl", "Click"], "sc.bg"], [["?"], "sc.help"], [["Esc"], "sc.esc"],
      ];
      body = `<h2>${esc(T("sc.title"))}</h2><dl class="shortcuts">` +
        rows.map(([keys, label]) => `<dt>${kb(keys)}</dt><dd>${esc(T(label))}</dd>`).join("") + `</dl>`;
    } else {
      body = `<div class="about-head">${ICON.gem}<div><h2>${esc(T("about.title"))}</h2><span>${status && status.version ? "v" + esc(status.version) + " · " : ""}${esc(T("lang.name"))}</span></div></div>` +
        `<p>${esc(T("about.body"))}</p><ul>${T("about.list").map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` +
        `<p class="warnline">${esc(T("about.warn"))}</p>`;
    }
    sheet.innerHTML = body + `<div class="sheet-actions"><button class="pill" id="sheetclose">${esc(T("close"))}</button></div>`;
    $("sheetclose").addEventListener("click", closeSheet);
    overlay.hidden = false;
    $("sheetclose").focus();
  }

  // ------------------------------------------------------------------ 시작
  const start = new URLSearchParams(location.search).get("u");
  newTab(start || "");
  if (!start) addr.focus();
})();
