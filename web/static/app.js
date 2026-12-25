// Caddy Panel client glue: drawer, tabs, copy, theme, confirm, Alpine data.
// No inline scripts and no eval — works under a strict CSP.
(function () {
  "use strict";

  // ----- theme: auto → light → dark -----
  var order = ["auto", "light", "dark"];
  document.addEventListener("click", function (e) {
    var t = e.target.closest("[data-theme-toggle]");
    if (!t) return;
    var cur = document.documentElement.getAttribute("data-theme") || "auto";
    var next = order[(order.indexOf(cur) + 1) % order.length];
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("cp-theme", next); } catch (err) {}
    toast(next === "auto" ? "Theme: system" : "Theme: " + next);
  });

  // ----- mobile menu -----
  document.addEventListener("click", function (e) {
    if (e.target.closest("[data-menu-toggle]")) {
      document.body.classList.toggle("menu-open");
    } else if (document.body.classList.contains("menu-open") && !e.target.closest(".sidebar")) {
      document.body.classList.remove("menu-open");
    }
  });

  // ----- drawer -----
  function closeDrawer() {
    var d = document.getElementById("drawer");
    if (d) d.innerHTML = "";
    if (lastFocus && document.body.contains(lastFocus)) lastFocus.focus();
  }
  var lastFocus = null;
  document.addEventListener("click", function (e) {
    if (e.target.closest("[data-close-drawer]")) { e.preventDefault(); closeDrawer(); }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && document.querySelector("#drawer .drawer")) closeDrawer();
  });
  document.addEventListener("htmx:beforeRequest", function (e) {
    var tgt = e.detail && e.detail.target;
    if (tgt && tgt.id === "drawer") lastFocus = document.activeElement;
  });
  document.addEventListener("htmx:afterSwap", function (e) {
    if (e.target.id === "drawer") {
      var first = e.target.querySelector("[autofocus], input, select, button");
      if (first) first.focus();
    }
    initTabs(e.target);
  });

  // ----- tabs (role=tablist, data-tab / data-panel) -----
  function initTabs(root) {
    (root || document).querySelectorAll("[data-tabs]").forEach(function (box) {
      if (box.dataset.ready) return;
      box.dataset.ready = "1";
      var tabs = box.querySelectorAll(":scope > .tablist [role=tab]");
      function select(name, focus) {
        tabs.forEach(function (t) {
          var on = t.dataset.tab === name;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          if (on && focus) t.focus();
        });
        box.querySelectorAll(":scope > [data-panel]").forEach(function (p) {
          p.hidden = p.dataset.panel !== name;
        });
      }
      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () { select(t.dataset.tab); });
        t.addEventListener("keydown", function (e) {
          var d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
          if (!d) return;
          e.preventDefault();
          var n = tabs[(i + d + tabs.length) % tabs.length];
          select(n.dataset.tab, true);
        });
      });
      // Show the tab containing a server-side validation error, if any.
      select(tabs.length ? tabs[0].dataset.tab : "");
    });
  }
  document.addEventListener("DOMContentLoaded", function () { initTabs(document); });

  // ----- conditional fields: data-when="field=a|b" -----
  function syncWhen(root) {
    (root || document).querySelectorAll("[data-when]").forEach(function (el) {
      var form = el.closest("form");
      if (!form) return;
      var spec = el.dataset.when.split("=");
      var f = form.elements[spec[0]];
      if (!f) return;
      var v = f.value;
      if (f instanceof RadioNodeList) v = f.value;
      var on = spec[1].split("|").indexOf(v) >= 0;
      el.hidden = !on;
    });
  }
  document.addEventListener("change", function (e) {
    if (e.target.form) syncWhen(e.target.form);
  });
  document.addEventListener("DOMContentLoaded", function () { syncWhen(document); });

  // Section list (nav[data-toc]): marks the link of the section being read.
  function initToc() {
    var nav = document.querySelector("nav[data-toc]");
    if (!nav) return;
    var items = [];
    nav.querySelectorAll('a[href^="#"]').forEach(function (a) {
      var el = document.getElementById(a.getAttribute("href").slice(1));
      if (el) items.push({ a: a, el: el });
    });
    if (!items.length) return;
    var queued = false, picked = null;
    items.forEach(function (it) { it.a.addEventListener("click", function () { picked = it; later(); }); });
    function mark() {
      queued = false;
      var cur = items[0];
      items.forEach(function (it) { if (it.el.getBoundingClientRect().top <= 120) cur = it; });
      // At the very bottom the last sections can be too short to reach the line.
      // The section just picked in the list wins there, as long as it is on screen.
      if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) {
        var r = picked && picked.el.getBoundingClientRect();
        cur = r && r.top >= 0 && r.top < window.innerHeight ? picked : items[items.length - 1];
      }
      items.forEach(function (it) {
        if (it === cur) it.a.setAttribute("aria-current", "location"); else it.a.removeAttribute("aria-current");
      });
    }
    function later() { if (!queued) { queued = true; window.requestAnimationFrame(mark); } }
    window.addEventListener("scroll", later, { passive: true });
    window.addEventListener("resize", later);
    // Scrolling by hand ends the pick; the smooth scroll after a click does not.
    ["wheel", "touchmove", "keydown"].forEach(function (ev) {
      window.addEventListener(ev, function () { picked = null; }, { passive: true });
    });
    mark();
  }
  document.addEventListener("DOMContentLoaded", initToc);
  document.addEventListener("htmx:afterSwap", function (e) { syncWhen(e.target); });

  // ----- Tab inserts a tab in code textareas (Esc then Tab leaves) -----
  var tabEscape = false;
  document.addEventListener("keydown", function (e) {
    var ta = e.target;
    if (!ta.matches || !ta.matches("textarea[data-tab-indent]")) return;
    if (e.key === "Escape") { tabEscape = true; return; }
    if (e.key !== "Tab" || e.shiftKey || tabEscape) { tabEscape = false; return; }
    e.preventDefault();
    var s = ta.selectionStart, end = ta.selectionEnd;
    ta.value = ta.value.slice(0, s) + "\t" + ta.value.slice(end);
    ta.selectionStart = ta.selectionEnd = s + 1;
  });

  // ----- copy to clipboard -----
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy], [data-copy-target]");
    if (!b) return;
    var text = b.dataset.copy;
    if (!text && b.dataset.copyTarget) {
      var el = document.querySelector(b.dataset.copyTarget);
      text = el ? el.textContent : "";
    }
    if (!text) return;
    var done = function () { toast(document.documentElement.lang === "ru" ? "Скопировано" : "Copied"); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done);
    } else {
      var ta = document.createElement("textarea");
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (err) {}
      ta.remove();
    }
  });

  // ----- confirm for plain forms -----
  document.addEventListener("submit", function (e) {
    var f = e.target.closest("form[data-confirm]");
    if (f && !window.confirm(f.dataset.confirm)) e.preventDefault();
  }, true);

  // ----- selects that submit their form on change -----
  document.documentElement.classList.add("js");
  document.addEventListener("change", function (e) {
    var el = e.target.closest("select[data-autosubmit]");
    if (el && el.form) el.form.requestSubmit();
  });

  // ----- toasts -----
  function toast(msg) {
    var box = document.getElementById("toasts");
    if (!box) return;
    var t = document.createElement("div");
    t.className = "toast";
    t.textContent = msg;
    box.appendChild(t);
    setTimeout(function () { t.classList.add("out"); }, 1800);
    setTimeout(function () { t.remove(); }, 2300);
  }
  document.addEventListener("htmx:responseError", function (e) {
    if (e.detail.xhr.status >= 500) toast("Error " + e.detail.xhr.status);
  });
  document.addEventListener("htmx:sendError", function () { toast("Network error"); });

  // ----- Alpine components (CSP build: no inline expressions) -----
  document.addEventListener("alpine:init", function () {
    function form() {
      return {
        scheme: "http",
        tls: "",
        init: function () {
          this.scheme = this.$el.dataset.scheme || "http";
          this.tls = this.$el.dataset.tls || "";
        },
        get isHTTPS() { return this.scheme === "https"; },
        get isDefault() { return this.tls === ""; },
        get isInternal() { return this.tls === "internal"; },
        get isLocalACME() { return this.tls === "local_acme"; },
        get isPublicACME() { return this.tls === "public_acme"; },
        get isACME() { return this.tls === "local_acme" || this.tls === "public_acme"; },
        get isCustom() { return this.tls === "custom"; },
        get isNone() { return this.tls === "none"; }
      };
    }
    window.Alpine.data("issuerForm", function () {
      return {
        challenge: "",
        init: function () { this.challenge = this.$el.dataset.challenge || ""; },
        get isDNS() { return this.challenge === "dns-01"; }
      };
    });
    window.Alpine.data("publishForm", form);
    window.Alpine.data("siteForm", form);
  });
})();
