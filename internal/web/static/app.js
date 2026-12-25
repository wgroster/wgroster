// Portal UI behaviour. Loaded as an external script so the page can ship a
// strict Content-Security-Policy (no inline scripts or event handlers).
(function () {
  "use strict";

  var PLACEHOLDER = "<YOUR_PRIVATE_KEY>";
  var pendingForm = null; // form awaiting confirmation in the styled dialog

  function flash(btn, text) {
    var old = btn.textContent;
    btn.textContent = text;
    setTimeout(function () { btn.textContent = old; }, 1200);
  }

  // copyText copies to the clipboard, using the async Clipboard API in a secure
  // context and falling back to a hidden-textarea execCommand otherwise (the
  // Clipboard API is unavailable over plain HTTP, e.g. in development).
  function copyText(text, btn) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        function () { flash(btn, "copied!"); },
        function () { fallbackCopy(text, btn); }
      );
      return;
    }
    fallbackCopy(text, btn);
  }

  function fallbackCopy(text, btn) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    flash(btn, ok ? "copied!" : "copy failed");
  }

  // renderQR draws text as a QR code (byte mode, UTF-8, error correction L)
  // into target, as inline SVG of about px pixels including a 4-module quiet
  // zone. Cells stay a whole number of pixels: fractional ones render unevenly
  // and stop decoding at this size. The SVG carries no style attribute, so it
  // is fine under the CSP.
  function renderQR(target, text, px) {
    qrcode.stringToBytes = qrcode.stringToBytesFuncs["UTF-8"];
    var q = qrcode(0, "L");
    q.addData(text, "Byte");
    q.make();
    var cell = Math.max(2, Math.round(px / (q.getModuleCount() + 8)));
    target.innerHTML = q.createSvgTag({ cellSize: cell, margin: cell * 4 });
  }

  // buildConfig returns the configuration with the placeholder replaced by the
  // private key typed in the (browser-only) field, or null if not available.
  function buildConfig() {
    var conf = document.getElementById("conf");
    var pk = document.getElementById("privkey");
    if (!conf || !pk) return null;
    var v = pk.value.trim();
    if (!v) return null;
    return conf.textContent.replace(PLACEHOLDER, v);
  }

  function showMsg(text) {
    var el = document.getElementById("qrmsg");
    if (!el) return;
    el.textContent = text || "";
    el.classList.toggle("hidden", !text);
  }

  function base64(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function closeMenus() {
    document.querySelectorAll("details[data-menu][open]").forEach(function (d) {
      d.removeAttribute("open");
    });
  }

  function markTheme() {
    var cur = (window.WGTheme && window.WGTheme.get()) || "system";
    document.querySelectorAll("[data-theme]").forEach(function (b) {
      // A radio group: the checked choice is the one tab stop (roving
      // tabindex). Styled by .theme-btn[aria-checked="true"] in the CSS, since
      // classes toggled from JS are invisible to the Tailwind scanner.
      var on = b.getAttribute("data-theme") === cur;
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
  }

  // Arrow keys move through the theme radio group and apply the choice, as a
  // native radio group would.
  document.addEventListener("keydown", function (e) {
    var b = e.target;
    if (!b || !b.hasAttribute || !b.hasAttribute("data-theme")) return;
    var step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    var all = Array.prototype.slice.call(b.closest("[role=radiogroup]").querySelectorAll("[data-theme]"));
    var next = all[(all.indexOf(b) + step + all.length) % all.length];
    if (window.WGTheme) window.WGTheme.set(next.getAttribute("data-theme"));
    markTheme();
    next.focus();
  });

  document.addEventListener("click", function (e) {
    // Close any open dropdown when the click lands outside it.
    document.querySelectorAll("details[data-menu][open]").forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });

    // Clicking the backdrop of a <dialog> closes it (target is the dialog itself).
    if (e.target.tagName === "DIALOG") { e.target.close(); return; }

    var t = e.target.closest ? e.target.closest("[data-copy],[data-copy-text],[data-action],[data-dialog],[data-close],[data-flash-close],[data-theme],[data-confirm-ok],[data-toggle],[data-reveal],[role=tab]") : null;
    if (!t) return;

    if (t.hasAttribute("data-reveal")) {
      // Unblur every .secret inside the target (CSS keys off data-revealed).
      var box = document.getElementById(t.getAttribute("data-reveal"));
      if (!box) return;
      var shown = !box.hasAttribute("data-revealed");
      box.toggleAttribute("data-revealed", shown);
      t.setAttribute("aria-pressed", shown ? "true" : "false");
      t.textContent = shown ? "hide" : "show";
      t.setAttribute("aria-label", shown ? "Hide the token" : "Show the token");
      return;
    }
    if (t.hasAttribute("data-toggle")) {
      toggleRegion(t.getAttribute("data-toggle"));
      return;
    }
    if (t.getAttribute("role") === "tab") {
      selectTab(t);
      return;
    }

    if (t.hasAttribute("data-confirm-ok")) {
      var pf = pendingForm;
      pendingForm = null;
      var pd = t.closest("dialog");
      if (pd) pd.close();
      if (pf) pf.submit();
      return;
    }
    if (t.hasAttribute("data-theme")) {
      if (window.WGTheme) window.WGTheme.set(t.getAttribute("data-theme"));
      markTheme();
      return;
    }
    if (t.hasAttribute("data-dialog")) {
      closeMenus();
      var dlg = document.getElementById(t.getAttribute("data-dialog"));
      if (dlg && dlg.showModal) dlg.showModal();
      return;
    }
    if (t.hasAttribute("data-close")) {
      var open = t.closest("dialog");
      if (open) open.close();
      return;
    }
    if (t.hasAttribute("data-flash-close")) {
      var fl = t.closest("[data-flash]");
      if (fl) dismissFlash(fl);
      return;
    }

    if (t.hasAttribute("data-copy")) {
      var el = document.querySelector(t.getAttribute("data-copy"));
      if (el) copyText(el.textContent, t);
      return;
    }

    // data-copy-text carries the value itself, for a control that shows an
    // abbreviation of what it copies (a public key on a listing row).
    if (t.hasAttribute("data-copy-text")) {
      copyText(t.getAttribute("data-copy-text"), t);
      return;
    }

    var action = t.getAttribute("data-action");
    if (action === "qr") {
      var conf = buildConfig();
      if (!conf) { showMsg("Enter your private key first."); return; }
      if (typeof qrcode === "undefined") { showMsg("QR library could not be loaded."); return; }
      showMsg("");
      var qrBox = document.getElementById("qr");
      qrBox.classList.remove("hidden");
      renderQR(qrBox, conf, 240);
    } else if (action === "download-complete") {
      var c = buildConfig();
      if (!c) { showMsg("Enter your private key first."); return; }
      showMsg("");
      var fname = (t.getAttribute("data-fname") || "wg").replace(/[^A-Za-z0-9_-]/g, "_");
      var blob = new Blob([c], { type: "text/plain" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = fname + ".conf";
      a.click();
      URL.revokeObjectURL(a.href);
    } else if (action === "genkey") {
      // Generate a WireGuard (Curve25519) keypair entirely in the browser.
      if (typeof nacl === "undefined") { window.alert("Key generation library not loaded."); return; }
      var kp = nacl.box.keyPair();
      var pkInput = document.getElementById("public_key");
      if (pkInput) pkInput.value = base64(kp.publicKey);
      // Reveal the box first, then write the key into it, so the live region is
      // rendered when its content changes (announced to screen readers). Move
      // focus there too for keyboard users.
      var box = document.getElementById("keypair-out");
      if (box) box.classList.remove("hidden");
      var out = document.getElementById("privkey-out");
      if (out) out.textContent = base64(kp.secretKey);
      if (box && box.focus) box.focus();
    } else if (action === "download-el") {
      var src = document.querySelector(t.getAttribute("data-target"));
      if (!src) return;
      var dn = (t.getAttribute("data-fname") || "wg").replace(/[^A-Za-z0-9_-]/g, "_");
      var b = new Blob([src.textContent], { type: "text/plain" });
      var dl = document.createElement("a");
      dl.href = URL.createObjectURL(b);
      dl.download = dn + ".conf";
      dl.click();
      URL.revokeObjectURL(dl.href);
    } else if (action === "enroll") {
      enroll(t);
    }
  });

  // Disclosure panels: every [data-toggle=id] control shows/hides #id and
  // mirrors the state in aria-expanded. Opening moves focus to the first field
  // of the visible tab, since that is what the user opened the panel to fill.
  function toggleRegion(id) {
    var region = document.getElementById(id);
    if (!region) return;
    var open = !region.classList.toggle("hidden");
    // Only openers outside the panel carry aria-expanded; a close button
    // inside it is gone whenever the panel is collapsed.
    var controls = Array.prototype.filter.call(document.querySelectorAll('[data-toggle="' + id + '"]'),
      function (c) { return !region.contains(c); });
    controls.forEach(function (c) { c.setAttribute("aria-expanded", open ? "true" : "false"); });
    if (open) {
      // offsetParent is null for anything inside a hidden tab panel.
      var field = Array.prototype.find.call(
        region.querySelectorAll('input:not([type=hidden]):not([type=radio])'),
        function (f) { return f.offsetParent !== null; });
      if (field) field.focus();
    } else {
      // Focus was inside the panel that just vanished: hand it back to the
      // opener outside it rather than dropping it on <body>.
      if (controls[0]) controls[0].focus();
    }
  }

  // Tabs (WAI-ARIA pattern): one selected tab, its panel shown, the others
  // hidden and out of the tab order; arrow keys move between tabs.
  function selectTab(tab) {
    var list = tab.closest("[role=tablist]");
    if (!list) return;
    list.querySelectorAll("[role=tab]").forEach(function (x) {
      var on = x === tab;
      x.setAttribute("aria-selected", on ? "true" : "false");
      x.setAttribute("tabindex", on ? "0" : "-1");
      var panel = document.getElementById(x.getAttribute("aria-controls"));
      if (panel) panel.hidden = !on;
    });
  }

  document.addEventListener("keydown", function (e) {
    var tab = e.target;
    if (!tab || !tab.getAttribute || tab.getAttribute("role") !== "tab") return;
    var tabs = Array.prototype.slice.call(tab.closest("[role=tablist]").querySelectorAll("[role=tab]"));
    var i = tabs.indexOf(tab), next = null;
    if (e.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
    else if (e.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
    else if (e.key === "Home") next = tabs[0];
    else if (e.key === "End") next = tabs[tabs.length - 1];
    if (!next) return;
    e.preventDefault();
    selectTab(next);
    next.focus();
  });

  // Hints. Elements marked .cursor-help carry an explanation in title, which
  // mouse users alone can see. Turn each into a hint that works everywhere:
  // the text is copied into an sr-only span (read with the element by screen
  // readers), the element becomes focusable unless it sits inside a control,
  // and a bubble shows on hover, focus and tap. The native title is dropped so
  // the two never show at once. Re-run on every htmx swap (polled lists).
  var tipBox = null, tipOwner = null;
  function tipBubble() {
    if (!tipBox) {
      tipBox = document.createElement("div");
      tipBox.className = "tip";
      tipBox.setAttribute("aria-hidden", "true"); // the sr-only copy is what is read
      tipBox.hidden = true;
      document.body.appendChild(tipBox);
    }
    return tipBox;
  }
  function showTip(el) {
    var box = tipBubble();
    box.textContent = el.getAttribute("data-tip");
    box.hidden = false;
    tipOwner = el;
    var r = el.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
    var left = Math.max(8, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - 8));
    var top = r.bottom + 6;
    if (top + h > window.innerHeight - 8) top = r.top - h - 6; // no room below: flip up
    box.style.left = left + "px";
    box.style.top = top + "px";
  }
  function hideTip() {
    if (tipBox) tipBox.hidden = true;
    tipOwner = null;
  }
  function initTips(root) {
    (root || document).querySelectorAll(".cursor-help[title]").forEach(function (el) {
      var text = el.getAttribute("title");
      el.removeAttribute("title");
      if (!text) return;
      el.setAttribute("data-tip", text);
      var sr = document.createElement("span");
      sr.className = "sr-only";
      sr.textContent = " (" + text + ")";
      el.appendChild(sr);
      if (!el.parentElement.closest("a,button,summary,label,[role=button]")) el.tabIndex = 0;
    });
  }
  document.addEventListener("mouseover", function (e) {
    var el = e.target.closest && e.target.closest("[data-tip]");
    if (el && el !== tipOwner) showTip(el);
    else if (!el && tipOwner && !tipOwner.contains(document.activeElement)) hideTip();
  });
  document.addEventListener("focusin", function (e) {
    if (e.target.hasAttribute && e.target.hasAttribute("data-tip")) showTip(e.target);
    else hideTip();
  });
  document.addEventListener("click", function (e) {
    // Touch has no hover: a tap toggles the hint.
    var el = e.target.closest && e.target.closest("[data-tip]");
    if (!el) { hideTip(); return; }
    if (el === tipOwner && e.pointerType === "touch") hideTip(); else showTip(el);
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") hideTip(); });
  window.addEventListener("scroll", hideTip, { passive: true });
  initTips();
  // Whole document: after an outerHTML swap, detail.target is the element that
  // was replaced, not the new one. Converted elements have no title left, so a
  // rescan only touches what the swap brought in.
  document.body.addEventListener("htmx:afterSwap", function () {
    hideTip();
    initTips();
  });

  // Install instructions: open on the visitor's platform. The server renders
  // Linux selected, which is also the fallback for anything unrecognised.
  (function preselectOSTab() {
    var list = document.querySelector("[data-os-tabs]");
    if (!list) return;
    var ua = navigator.userAgent || "";
    var os = /Android|iPhone|iPad|iPod/.test(ua) ? "mobile"
      : /Windows/.test(ua) ? "windows"
      : /Macintosh|Mac OS X/.test(ua) ? "macos" : "linux";
    var tab = document.getElementById("os-" + os);
    if (tab && list.contains(tab)) selectTab(tab);
  })();

  // Self-enrollment: generate keys in the browser, reserve an IP server-side,
  // and assemble the full config locally for a scan-once mobile setup.
  function enrollMsg(text) {
    var el = document.getElementById("enroll-msg");
    if (!el) return;
    el.textContent = text || "";
    el.classList.toggle("hidden", !text);
  }

  function enroll(btn) {
    if (typeof nacl === "undefined") { enrollMsg("Key generation library not loaded."); return; }
    var nameEl = document.getElementById("enroll-name");
    var name = nameEl ? nameEl.value.trim() : "";
    if (!name) { enrollMsg("Enter a device name first."); return; }
    enrollMsg("");

    // The icon picker sits outside a form (this block posts by fetch), so read
    // the checked radio from its own container.
    var iconEl = document.querySelector('#enroll-icons input[name="icon"]:checked');
    var kp = nacl.box.keyPair();
    var priv = base64(kp.secretKey);
    var body = "csrf=" + encodeURIComponent(btn.getAttribute("data-csrf")) +
      "&name=" + encodeURIComponent(name) +
      "&icon=" + encodeURIComponent(iconEl ? iconEl.value : "phone") +
      "&public_key=" + encodeURIComponent(base64(kp.publicKey));

    fetch("/machines/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body,
    }).then(function (r) {
      if (!r.ok) return r.text().then(function (tx) { throw new Error(tx.trim() || ("HTTP " + r.status)); });
      return r.json();
    }).then(function (d) {
      var conf = "[Interface]\nPrivateKey = " + priv + "\nAddress = " + d.address + "\n";
      if (d.dns) conf += "DNS = " + d.dns + "\n";
      if (d.mtu) conf += "MTU = " + d.mtu + "\n";
      conf += "\n[Peer]\nPublicKey = " + d.peer.public_key + "\n";
      if (d.peer.preshared_key) conf += "PresharedKey = " + d.peer.preshared_key + "\n";
      conf += "Endpoint = " + d.peer.endpoint + "\nAllowedIPs = " + d.peer.allowed_ips + "\n";
      if (d.peer.persistent_keepalive) conf += "PersistentKeepalive = " + d.peer.persistent_keepalive + "\n";

      var res = document.getElementById("enroll-result");
      if (res) res.classList.remove("hidden");
      var pre = document.getElementById("enroll-conf");
      if (pre) pre.textContent = conf;
      var qr = document.getElementById("enroll-qr");
      if (qr && typeof qrcode !== "undefined") renderQR(qr, conf, 220);
      var dl = document.querySelector('[data-action="download-el"][data-target="#enroll-conf"]');
      if (dl) dl.setAttribute("data-fname", name);
      if (res && res.focus) res.focus();
    }).catch(function (e) { enrollMsg("Enrollment failed: " + e.message); });
  }

  // Confirmation prompts for destructive forms — styled modal, with a native
  // confirm() fallback if the dialog is unavailable.
  document.addEventListener("submit", function (e) {
    var f = e.target;
    if (!f || !f.hasAttribute || !f.hasAttribute("data-confirm")) return;
    e.preventDefault();
    var dlg = document.getElementById("confirm-dialog");
    var msg = document.getElementById("confirm-message");
    if (!dlg || !dlg.showModal || !msg) {
      if (window.confirm(f.getAttribute("data-confirm"))) f.submit();
      return;
    }
    pendingForm = f;
    msg.textContent = f.getAttribute("data-confirm");
    dlg.showModal();
  });

  // Escape closes open dropdown menus (native <dialog> already handles Escape).
  // "/" focuses the page's search box (unless already typing in a field).
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { closeMenus(); return; }
    // Enter/Space activate a non-button element that opens a dialog (e.g. a
    // clickable table row with tabindex+role="button"). Native buttons/links
    // already emit a click on these keys, so exclude them to avoid firing twice.
    if (e.key === "Enter" || e.key === " ") {
      var act = e.target;
      if (act && act.hasAttribute && act.hasAttribute("data-dialog") &&
          act.tagName !== "BUTTON" && act.tagName !== "A") {
        e.preventDefault();
        act.click();
      }
      return;
    }
    if (e.key === "/") {
      var tag = (e.target && e.target.tagName) || "";
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag)) return;
      var box = document.getElementById("m-search") || document.getElementById("e-search") ||
        document.getElementById("a-search");
      if (box) { e.preventDefault(); box.focus(); }
    }
  });

  markTheme();

  // Flash/error banners: fade out on dismiss, auto-hide after a few seconds, and
  // strip the ok/err query params so a reload does not re-show a stale message.
  function dismissFlash(el) {
    el.style.transition = "opacity .3s";
    el.style.opacity = "0";
    setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 300);
  }

  function cleanFlashURL() {
    if (!window.history || !window.history.replaceState) return;
    var u = new URL(window.location.href);
    if (!u.searchParams.has("ok") && !u.searchParams.has("err")) return;
    u.searchParams.delete("ok");
    u.searchParams.delete("err");
    u.searchParams.delete("sig");
    window.history.replaceState({}, "", u.pathname + u.search + u.hash);
  }

  function initFlash() {
    var flashes = document.querySelectorAll("[data-flash]");
    if (!flashes.length) return;
    cleanFlashURL();
    flashes.forEach(function (el) {
      setTimeout(function () { dismissFlash(el); }, 6000);
    });
  }

  initFlash();

  // Poll gating: an auto-refreshing (hx-trigger="every …") element marked
  // data-poll must not swap while the user is mid-edit (a dialog is open) or
  // typing in a field — that would close the modal or drop focus. Cancelling the
  // request leaves htmx's timer running, so the next tick refreshes normally.
  function pollBlocked(el) {
    if (document.querySelector("dialog[open]")) return true;
    // An open row menu would snap shut under a swap (Safari does not even
    // focus the clicked <summary>, so the focus check below misses it).
    if (el && el.querySelector && el.querySelector("details[data-menu][open]")) return true;
    var a = document.activeElement;
    if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return true;
    // Focus is inside the region about to be swapped (e.g. a keyboard-focused
    // table row): swapping would drop that focus, so defer to the next tick.
    if (el && a && a !== document.body && el.contains && el.contains(a)) return true;
    return false;
  }
  document.body.addEventListener("htmx:beforeRequest", function (e) {
    var el = e.detail && e.detail.elt;
    if (el && el.hasAttribute && el.hasAttribute("data-poll") && pollBlocked(el)) {
      e.preventDefault();
    }
  });

  // Client-side flash banner, reusing the server flash markup/behaviour so it
  // dismisses the same way. Used to surface htmx request failures.
  function toast(text, kind) {
    var main = document.querySelector("main");
    if (!main) return;
    var box = document.createElement("div");
    box.setAttribute("data-flash", "");
    box.setAttribute("role", kind === "ok" ? "status" : "alert");
    box.className = "relative mb-4 rounded-lg border px-4 py-3 pr-10 text-sm " +
      (kind === "ok"
        ? "border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300"
        : "border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300");
    box.textContent = text;
    var x = document.createElement("button");
    x.type = "button";
    x.setAttribute("data-flash-close", "");
    x.setAttribute("aria-label", "Dismiss");
    x.className = "absolute top-2 right-2 text-lg leading-none opacity-60 hover:opacity-100";
    x.innerHTML = "&times;";
    box.appendChild(x);
    main.insertBefore(box, main.firstChild);
    setTimeout(function () { dismissFlash(box); }, 6000);
  }

  // Global htmx failure handling: without this, a failed fetch is silent and a
  // panel loaded via htmx (e.g. the peer drawer) stays stuck on "Loading…".
  function onHtmxError(e) {
    var d = e.detail || {};
    if (d.target && d.target.id === "peer-drawer-body") {
      d.target.innerHTML = '<p class="p-6 text-sm text-red-600 dark:text-red-400">Could not load details. Please retry.</p>';
    }
    // Background polls retry on their own — don't spam a toast for them.
    var el = d.elt;
    if (el && el.hasAttribute && el.hasAttribute("data-poll")) return;
    toast("Something went wrong talking to the server. Please retry.", "err");
  }
  document.body.addEventListener("htmx:responseError", onHtmxError);
  document.body.addEventListener("htmx:sendError", onHtmxError);
  document.body.addEventListener("htmx:timeout", onHtmxError);

  // Generic client-side filtering: a search input plus optional status chips.
  // Items carry data-haystack/data-status/data-online; groups (data-group)
  // collapse when they hold no visible item. Items are re-queried on each apply
  // so the filter survives an htmx poll swap that replaces the list.
  var filterAppliers = [];
  function initFilter(searchId, chipAttr, itemSel, groupSel) {
    var search = document.getElementById(searchId);
    var emptyEl = document.getElementById(searchId + "-empty");
    if (!search && !document.querySelector(itemSel)) return;
    var filter = "all";
    var chips = document.querySelectorAll("[" + chipAttr + "]");

    // Press one chip (and only one), keep the choice in ?filter= so a reload
    // or a shared link lands on the same view, then re-filter.
    function select(name, updateURL) {
      // Unknown names (a stale or hand-edited ?filter=) leave the chips alone.
      var known = Array.prototype.some.call(chips, function (x) { return x.getAttribute(chipAttr) === name; });
      if (!known) return false;
      chips.forEach(function (x) {
        x.setAttribute("aria-pressed", x.getAttribute(chipAttr) === name ? "true" : "false");
      });
      filter = name;
      if (updateURL && window.history && window.history.replaceState) {
        var u = new URL(window.location.href);
        if (name === "all") u.searchParams.delete("filter");
        else u.searchParams.set("filter", name);
        window.history.replaceState({}, "", u.pathname + u.search + u.hash);
      }
      apply();
      return true;
    }

    function apply() {
      var items = document.querySelectorAll(itemSel);
      var q = (search && search.value || "").trim().toLowerCase();
      var visibleCount = 0;
      items.forEach(function (el) {
        var hay = el.getAttribute("data-haystack") || "";
        var st = el.getAttribute("data-status");
        var on = el.getAttribute("data-online") === "1";
        var okText = !q || hay.indexOf(q) >= 0;
        var okFilter = filter === "all" ||
          (filter === "pending" && st === "pending") ||
          (filter === "online" && on) ||
          (filter === "offline" && st === "active" && !on) ||
          (filter === "disabled" && st === "disabled") ||
          (filter === "dormant" && el.getAttribute("data-dormant") === "1");
        var show = okText && okFilter;
        el.style.display = show ? "" : "none";
        if (show) visibleCount++;
      });
      if (emptyEl) emptyEl.classList.toggle("hidden", visibleCount > 0);
      if (groupSel) {
        document.querySelectorAll(groupSel).forEach(function (g) {
          var visible = Array.prototype.some.call(g.querySelectorAll(itemSel), function (el) {
            return el.style.display !== "none";
          });
          g.style.display = visible ? "" : "none";
        });
      }
    }

    if (search) search.addEventListener("input", apply);
    // The selected look comes from .chip[aria-pressed="true"] in the CSS, so
    // screen readers and the styling read the same state.
    chips.forEach(function (b) {
      b.addEventListener("click", function () { select(b.getAttribute(chipAttr), true); });
    });
    // Shortcut links (e.g. the "N pending approvals" badge) press a chip in
    // place instead of reloading the page.
    document.querySelectorAll("[data-filter-jump]").forEach(function (a) {
      a.addEventListener("click", function (e) {
        if (select(a.getAttribute("data-filter-jump"), true)) e.preventDefault();
      });
    });
    var initial = new URL(window.location.href).searchParams.get("filter");
    if (!initial || !select(initial, false)) apply();
    filterAppliers.push(apply);
  }

  initFilter("m-search", "data-mfilter", ".m-item", ".m-group");
  initFilter("e-search", "data-efilter", ".e-item", null);
  initFilter("a-search", "data-afilter", ".a-item", null);

  // After a poll swap replaces a list, re-apply the active search/filter so the
  // freshly rendered items honour it (the search box and chips live outside the
  // swapped region, so their state persists).
  document.body.addEventListener("htmx:afterSwap", function () {
    filterAppliers.forEach(function (fn) { fn(); });
  });
})();
