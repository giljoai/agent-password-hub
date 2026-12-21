(function () {
  "use strict";

  function csrfCookieName() {
    var meta = document.querySelector('meta[name="csrf-cookie-name"]');
    var value = meta ? meta.getAttribute("content") : "";
    return value || "gph_csrf";
  }

  function getCookie(name) {
    var parts = ("; " + document.cookie).split("; " + name + "=");
    if (parts.length === 2) return decodeURIComponent(parts.pop().split(";").shift());
    return "";
  }

  function normalize(text) {
    return (text || "").toLowerCase().replace(/[\s_\-./]+/g, " ").trim();
  }

  // ---- times in the owner's own time zone -----------------------------
  // The server often runs on UTC. It sends each time as <time datetime=...>
  // and the browser shows it in the zone of the computer the owner sits at.
  function localTimes(root) {
    var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    function pad(n) { return (n < 10 ? "0" : "") + n; }
    function zoneName(d) {
      try {
        var part = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })
          .formatToParts(d).filter(function (p) { return p.type === "timeZoneName"; })[0];
        return part ? " " + part.value : "";
      } catch (e) { return ""; }
    }
    var now = new Date();
    var today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    root.querySelectorAll("time[data-fmt]").forEach(function (el) {
      var d = new Date(el.getAttribute("datetime"));
      if (isNaN(d.getTime())) return;
      var hm = pad(d.getHours()) + ":" + pad(d.getMinutes());
      var full = d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + hm + zoneName(d);
      var text = full;
      if (el.getAttribute("data-fmt") === "friendly") {
        var day = new Date(d.getFullYear(), d.getMonth(), d.getDate());
        var days = Math.round((today - day) / 86400000);
        if (days === 0) text = "today " + hm;
        else if (days === 1) text = "yesterday " + hm;
        else if (d.getFullYear() === now.getFullYear()) text = d.getDate() + " " + months[d.getMonth()];
        else text = d.getDate() + " " + months[d.getMonth()] + " " + d.getFullYear();
        el.title = full;
      }
      el.textContent = text;
    });
  }
  localTimes(document);

  // ---- fresh-authentication dialog --------------------------------------
  var reauthResolve = null;
  var reauthReject = null;
  var dialog = document.getElementById("reauth-dialog");
  var reauthForm = document.getElementById("reauth-form");
  var reauthPassword = document.getElementById("reauth-password");
  var reauthError = document.getElementById("reauth-error");
  var reauthCancel = document.getElementById("reauth-cancel");

  function promptReauth() {
    return new Promise(function (resolve, reject) {
      if (!dialog || typeof dialog.showModal !== "function") {
        reject(new Error("Fresh authentication is required. Reload and sign in again."));
        return;
      }
      reauthResolve = resolve;
      reauthReject = reject;
      if (reauthError) reauthError.textContent = "";
      if (reauthPassword) reauthPassword.value = "";
      dialog.showModal();
      if (reauthPassword) reauthPassword.focus();
    });
  }

  if (reauthForm) {
    reauthForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var password = reauthPassword ? reauthPassword.value : "";
      if (reauthError) reauthError.textContent = "";
      fetch("/api/v1/auth/reauth", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": getCookie(csrfCookieName()) },
        body: JSON.stringify({ password: password })
      })
        .then(function (resp) {
          return resp.json().then(function (data) { return { ok: resp.ok, data: data }; });
        })
        .then(function (result) {
          if (reauthPassword) reauthPassword.value = "";
          if (!result.ok) {
            if (reauthError) reauthError.textContent = (result.data.error && result.data.error.message) || "Re-authentication failed";
            return;
          }
          dialog.close();
          var resolve = reauthResolve;
          reauthResolve = null;
          reauthReject = null;
          if (resolve) resolve();
        })
        .catch(function () {
          if (reauthError) reauthError.textContent = "Re-authentication failed";
        });
    });
  }
  if (reauthCancel) {
    reauthCancel.addEventListener("click", function () {
      if (dialog) dialog.close();
      var reject = reauthReject;
      reauthResolve = null;
      reauthReject = null;
      if (reject) reject(new Error("Cancelled"));
    });
  }

  function rawFetch(url, options) {
    var opts = Object.assign({ credentials: "same-origin" }, options || {});
    var headers = Object.assign({}, opts.headers || {});
    headers["X-CSRF-Token"] = getCookie(csrfCookieName());
    opts.headers = headers;
    return fetch(url, opts);
  }

  function gphFetch(url, options) {
    return rawFetch(url, options).then(function (resp) {
      if (resp.status !== 401) return resp;
      return resp.clone().json().catch(function () { return {}; }).then(function (data) {
        if (!data.error || data.error.code !== "REAUTH_REQUIRED") return resp;
        return promptReauth().then(function () { return rawFetch(url, options); });
      });
    });
  }

  function parseError(resp, data) {
    if (data && data.error) return data.error.message || data.error.code || "Request failed";
    return "Request failed (" + resp.status + ")";
  }

  // ---- copy buttons -----------------------------------------------------
  document.addEventListener("click", function (event) {
    var btn = event.target.closest("[data-copy-target]");
    if (!btn) return;
    var target = document.querySelector(btn.getAttribute("data-copy-target"));
    if (!target) return;
    var text = target.textContent || "";
    if (!text) return;
    function tell(words) {
      // Keep the button's own icon and words, also after two quick clicks.
      if (!btn.copyParts) btn.copyParts = Array.prototype.slice.call(btn.childNodes);
      btn.textContent = words;
      window.clearTimeout(btn.copyTimer);
      btn.copyTimer = window.setTimeout(function () {
        btn.replaceChildren.apply(btn, btn.copyParts);
      }, 1200);
    }
    function done() { tell("Copied"); }
    function failed() { tell("Copy failed"); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        if (fallbackCopy(text)) done(); else failed();
      });
    } else if (fallbackCopy(text)) {
      done();
    } else {
      failed();
    }
  });

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "absolute";
    area.style.left = "-9999px";
    (document.querySelector("dialog:modal") || document.body).appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (err) { ok = false; }
    area.remove();
    return ok;
  }

  // ---- Settings and Help: one topic at a time, chosen by the address ----
  // The address can name a topic (#backup) or anything inside one (#automatic-backup).
  function topicSwitcher(root) {
    var panes = Array.prototype.slice.call(root.querySelectorAll(".topic-pane"));
    if (!panes.length) return;
    var wide = window.matchMedia("(min-width: 761px)");
    function key(pane) { return pane ? (pane.getAttribute("data-topic") || pane.id) : ""; }
    function showTopic() {
      var id = "";
      try { id = decodeURIComponent((location.hash || "").slice(1)); } catch (err) { id = ""; }
      var target = id ? document.getElementById(id) : null;
      var pane = target && root.contains(target) ? target.closest(".topic-pane") : null;
      // On a wide screen the first topic shows at once. On a phone the list shows first.
      if (!pane && wide.matches) pane = panes[0];
      root.classList.add("is-split");
      root.classList.toggle("has-topic", !!pane);
      panes.forEach(function (p) { p.hidden = p !== pane; });
      root.querySelectorAll("[data-topic-link]").forEach(function (link) {
        if (pane && link.getAttribute("data-topic-link") === key(pane)) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      });
      if (target && pane && target !== pane && pane.querySelector("h2") !== target) {
        if (typeof openDisclosureFor === "function") openDisclosureFor(target);
        target.scrollIntoView();
      }
    }
    window.addEventListener("hashchange", showTopic);
    wide.addEventListener("change", showTopic);
    root.querySelectorAll(".pane-back").forEach(function (link) {
      link.addEventListener("click", function (event) {
        event.preventDefault();
        history.pushState(null, "", location.pathname + location.search);
        showTopic();
      });
    });
    showTopic();
  }
  document.querySelectorAll("[data-settings], [data-topics]").forEach(topicSwitcher);

  // ---- Help search: keeps the topics that hold every word typed ----------
  var helpSearch = document.getElementById("help-search");
  var helpRoot = document.querySelector("[data-topics]");
  if (helpSearch && helpRoot) {
    helpSearch.hidden = false;
    var texts = {};
    helpRoot.querySelectorAll(".topic-pane").forEach(function (pane) {
      texts[pane.getAttribute("data-topic") || pane.id] = (pane.textContent || "").toLowerCase();
    });
    helpSearch.addEventListener("input", function () {
      var words = helpSearch.value.toLowerCase().split(/\s+/).filter(Boolean);
      var shown = 0;
      helpRoot.querySelectorAll("[data-topic-link]").forEach(function (link) {
        var text = texts[link.getAttribute("data-topic-link")] || "";
        var hit = words.every(function (w) { return text.indexOf(w) !== -1; });
        link.hidden = !hit;
        if (hit) shown += 1;
      });
      helpRoot.querySelector(".help-none").hidden = shown > 0;
    });
  }

  // ---- inspect a prompt before it is copied ------------------------------
  var inspectDialog = document.getElementById("inspect-dialog");
  document.addEventListener("click", function (event) {
    var btn = event.target.closest("[data-inspect]");
    if (btn && inspectDialog) {
      var source = document.querySelector(btn.getAttribute("data-inspect"));
      if (!source) return;
      document.getElementById("inspect-text").textContent = source.textContent;
      inspectDialog.querySelector("[data-inspect-name]").textContent =
        btn.getAttribute("data-inspect-title");
      inspectDialog.showModal();
      document.getElementById("inspect-text").scrollTop = 0;
      return;
    }
    // Close with the button, or with a click beside the popup. Escape works by itself.
    if (event.target.closest("[data-inspect-close]") || event.target === inspectDialog) {
      inspectDialog.close();
    }
  });

  // ---- harness setup prompts --------------------------------------------
  var harnessSelect = document.getElementById("harness-select");
  if (harnessSelect) {
    var dataNode = document.getElementById("harness-prompt-data");
    var promptTemplates = {};
    try { promptTemplates = JSON.parse(dataNode ? dataNode.textContent || "{}" : "{}"); }
    catch (err) { promptTemplates = {}; }
    var setupPromptBox = document.getElementById("setup-prompt");
    var behaviorPromptBox = document.getElementById("behavior-prompt");
    function applyHarness(name) {
      var prompts = promptTemplates[name];
      if (!prompts || !setupPromptBox || !behaviorPromptBox) return;
      setupPromptBox.textContent = prompts.setup_prompt || "";
      behaviorPromptBox.textContent = prompts.behavior_prompt || "";
    }
    harnessSelect.addEventListener("change", function () {
      applyHarness(harnessSelect.value);
    });
    // Keep the selector disabled until its listener and catalog are ready.
    applyHarness(harnessSelect.value);
    harnessSelect.disabled = !promptTemplates[harnessSelect.value];
  }

  // ---- maintenance workflow prompts -------------------------------------
  // Same pattern as the harness selector: a fixed, code-owned catalog is
  // embedded as JSON, the select stays disabled until this listener and the
  // initial sync have run, and only the pre block's text changes.
  var maintenanceSelect = document.getElementById("maintenance-select");
  if (maintenanceSelect) {
    var maintenanceDataNode = document.getElementById("maintenance-prompt-data");
    var maintenanceCatalog = {};
    try {
      maintenanceCatalog = JSON.parse(maintenanceDataNode ? maintenanceDataNode.textContent || "{}" : "{}");
    } catch (err) { maintenanceCatalog = {}; }
    var maintenancePromptBox = document.getElementById("maintenance-prompt");
    function applyMaintenance(name) {
      var text = maintenanceCatalog[name];
      if (!maintenancePromptBox || typeof text !== "string" || !text) return;
      maintenancePromptBox.textContent = text;
    }
    maintenanceSelect.addEventListener("change", function () {
      applyMaintenance(maintenanceSelect.value);
    });
    applyMaintenance(maintenanceSelect.value);
    maintenanceSelect.disabled = !maintenanceCatalog[maintenanceSelect.value];
  }

  // ---- explicit scope choices -------------------------------------------
  // The radio decides which list applies. JavaScript hides and disables the
  // other list; without JavaScript both stay reachable and the server
  // rejects an inconsistent combination fail-closed.
  document.querySelectorAll("[data-scope-group]").forEach(function (group) {
    var lists = group.querySelectorAll("[data-scope-list]");
    function applyScope(scope) {
      lists.forEach(function (list) {
        var active = list.getAttribute("data-scope-list") === scope;
        list.hidden = !active;
        list.querySelectorAll("input, textarea, select").forEach(function (el) {
          el.disabled = !active;
        });
      });
    }
    group.querySelectorAll("[data-scope-radio]").forEach(function (radio) {
      radio.addEventListener("change", function () { applyScope(radio.value); });
    });
    var checked = group.querySelector("[data-scope-radio]:checked");
    if (checked) applyScope(checked.value);
  });

  // ---- effective-access preview (before-save) ---------------------------
  // Collects only the scope, the selected ids and the use modes — never a
  // field value or a secret — and injects the server-rendered fragment.
  // Changing a preview input invalidates the displayed and pending results.
  document.querySelectorAll("[data-preview-access]").forEach(function (button) {
    var form = button.closest("form");
    var target = document.querySelector(button.getAttribute("data-preview-target"));
    if (!form || !target) return;
    var generation = 0;
    function checkedValues(name) {
      return Array.prototype.slice
        .call(form.querySelectorAll('input[name="' + name + '"]:checked:enabled'))
        .map(function (el) { return el.value; });
    }
    function collectPayload() {
      // The token form names its scope field entry_scope (matching the owner
      // API); the entry form keeps token_scope for its token-facing choice.
      var scopeName = button.getAttribute("data-preview-kind") === "token"
        ? "entry_scope"
        : "token_scope";
      var scope = form.querySelector("input[name='" + scopeName + "']:checked");
      if (button.getAttribute("data-preview-kind") === "token") {
        return {
          entry_scope: scope ? scope.value : "",
          entry_ids: checkedValues("entry_limit"),
          grants: checkedValues("grants")
        };
      }
      var payload = {
        token_scope: scope ? scope.value : "",
        token_ids: checkedValues("allowed_token_ids"),
        modes: checkedValues("modes")
      };
      // The Add entry page asks one question: no tools, all tools or chosen tools.
      var who = form.querySelector("input[name='who']:checked");
      if (who) {
        payload.token_scope = who.value === "all" ? "all_active" : "selected_only";
        if (who.value === "none") payload.modes = ["owner_only"];
      }
      var typeSelect = document.getElementById("entry_type");
      if (typeSelect && typeSelect.tagName === "SELECT") {
        payload.entry_type = typeSelect.value;
      }
      var entryId = button.getAttribute("data-entry-id");
      if (entryId) {
        payload.entry_id = entryId;
        payload.expected_revision = Number(button.getAttribute("data-expected-revision"));
      }
      return payload;
    }
    // The entry-form preview needs a chosen type before the server can judge
    // it; keep the button gated until then, like the harness selector.
    var typeSelect = document.getElementById("entry_type");
    var formStateNode = document.getElementById("entry-form-state");
    var isEditForm = false;
    try {
      isEditForm = !!(JSON.parse(formStateNode ? formStateNode.textContent || "{}" : "{}").is_edit);
    } catch (err) { isEditForm = false; }
    function syncPreviewReady() {
      if (button.getAttribute("data-preview-kind") !== "entry") return;
      if (isEditForm) { button.disabled = false; return; }
      button.disabled = !(typeSelect && typeSelect.value);
    }
    if (typeSelect && typeSelect.tagName === "SELECT") {
      typeSelect.addEventListener("change", syncPreviewReady);
    }
    syncPreviewReady();
    form.addEventListener("change", function (event) {
      if (!event.target.matches(
        "[data-scope-radio], [name='entry_limit'], [name='allowed_token_ids'], "
        + "[name='modes'], [name='grants'], [name='who'], #entry_type"
      )) return;
      generation += 1;
      target.hidden = true;
      target.textContent = "";
    });
    button.addEventListener("click", function () {
      var requestGeneration = ++generation;
      target.hidden = false;
      target.textContent = "Checking…";
      gphFetch(button.getAttribute("data-preview-access"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectPayload())
      })
        .then(function (resp) {
          return resp.text().then(function (text) { return { resp: resp, text: text }; });
        })
        .then(function (result) {
          if (requestGeneration !== generation) return;
          if (!result.resp.ok) {
            var message = "Preview failed (" + result.resp.status + ")";
            try {
              var data = JSON.parse(result.text);
              if (data.error && data.error.message) message = data.error.message;
            } catch (err) { /* keep the status fallback */ }
            target.textContent = message;
            return;
          }
          // The fragment is server-rendered by the shared partial with
          // autoescaped names and booleans only; no client value is
          // interpolated into it.
          target.innerHTML = result.text;
        })
        .catch(function (err) {
          if (requestGeneration === generation) target.textContent = err.message;
        });
    });
  });

  // ---- collapsible disclosures (presentation state only) ----------------
  // Only the fixed, code-defined section ids in this explicit allowlist may be
  // remembered, and only as booleans. No user input, names, values or tokens
  // are ever stored, and unknown keys (including unknown disc-* ids) are
  // rejected on both read and write.
  var DISCLOSURE_STORAGE_KEY = "gph-disclosures";
  var ALLOWED_DISCLOSURE_IDS = [
    "disc-entry-details",
    "disc-entry-access",
    "disc-entry-custom",
    "disc-entry-custom-edit",
    "disc-entry-metadata",
    "disc-ssh-import",
    "disc-ssh-templates",
    "disc-ssh-settings",
    "disc-ssh-run",
    "disc-api-call",
    "disc-settings-limits",
    "disc-settings-startup",
    "disc-settings-password",
    "disc-settings-backup",
    "disc-settings-tls",
    "disc-settings-prompts",
    "disc-token-scope",
    "disc-token-grants",
    "disc-token-permissions",
    "disc-entry-effective-access",
    "disc-import-help"
  ];
  var disclosureStorage = null;
  try {
    disclosureStorage = window.localStorage;
  } catch (err) {
    disclosureStorage = null;
  }

  function readDisclosureState() {
    if (!disclosureStorage) return {};
    try {
      var raw = disclosureStorage.getItem(DISCLOSURE_STORAGE_KEY);
      if (!raw) return {};
      var parsed = JSON.parse(raw);
      var clean = {};
      if (parsed && typeof parsed === "object") {
        Object.keys(parsed).forEach(function (id) {
          if (ALLOWED_DISCLOSURE_IDS.indexOf(id) !== -1 && typeof parsed[id] === "boolean") {
            clean[id] = parsed[id];
          }
        });
      }
      return clean;
    } catch (err) {
      return {};
    }
  }

  function writeDisclosureState(state) {
    if (!disclosureStorage) return;
    var clean = {};
    Object.keys(state).forEach(function (id) {
      if (ALLOWED_DISCLOSURE_IDS.indexOf(id) !== -1 && typeof state[id] === "boolean") {
        clean[id] = state[id];
      }
    });
    try {
      disclosureStorage.setItem(DISCLOSURE_STORAGE_KEY, JSON.stringify(clean));
    } catch (err) { /* storage unavailable: presentation state is simply lost */ }
  }

  function disclosureHasError(section) {
    if (section.querySelector(".alert-error, .form-error:not(:empty), [aria-invalid='true']")) {
      return true;
    }
    var warning = section.querySelector(".secret-warning");
    return !!(warning && !warning.hidden);
  }

  // Open every disclosure around an element, not only the nearest one, so a
  // nested section becomes visible even when its parents are closed.
  function openDisclosureFor(element) {
    // A Settings topic that is not in view comes back, so an answer is never hidden.
    var pane = element && element.closest ? element.closest(".topic-pane") : null;
    if (pane && pane.hidden && pane.id) location.hash = pane.id;
    var section = element && element.closest ? element.closest("[data-disclosure]") : null;
    while (section) {
      if (!section.open) section.open = true;
      section = section.parentElement
        ? section.parentElement.closest("[data-disclosure]")
        : null;
    }
  }

  var disclosureSections = Array.prototype.slice.call(
    document.querySelectorAll("[data-disclosure]")
  );
  var expandAllButton = document.getElementById("expand-all");
  var disclosureToolbar = document.getElementById("disclosure-toolbar");

  function visibleDisclosureSections() {
    return disclosureSections.filter(function (section) {
      return !section.closest("[hidden]");
    });
  }

  function updateExpandAll() {
    if (!expandAllButton) return;
    var sections = visibleDisclosureSections();
    var allOpen = sections.length > 0 && sections.every(function (section) {
      return section.open;
    });
    expandAllButton.disabled = sections.length === 0;
    expandAllButton.setAttribute("aria-expanded", String(allOpen));
    expandAllButton.textContent = allOpen ? "Collapse all" : "Expand all";
  }

  if (disclosureSections.length) {
    var savedDisclosureState = readDisclosureState();
    disclosureSections.forEach(function (section) {
      if (
        section.hasAttribute("data-persist") &&
        Object.prototype.hasOwnProperty.call(savedDisclosureState, section.id)
      ) {
        section.open = !!savedDisclosureState[section.id];
      }
      // Required and errored sections always open, even when stored closed:
      // the server marks them with data-force-open, and client-side markers
      // inside the section are checked here.
      if (section.hasAttribute("data-force-open")) section.open = true;
      if (disclosureHasError(section)) section.open = true;
    });
    // Shared Expand all lives outside the individual summaries and stays
    // unavailable until its handler is bound and the sections are synced.
    if (expandAllButton) expandAllButton.addEventListener("click", function () {
      var sections = visibleDisclosureSections();
      var anyClosed = sections.some(function (section) {
        return !section.open;
      });
      sections.forEach(function (section) {
        section.open = anyClosed;
      });
      updateExpandAll();
    });
    disclosureSections.forEach(function (section) {
      section.addEventListener("toggle", function () {
        updateExpandAll();
        if (!section.hasAttribute("data-persist")) return;
        if (ALLOWED_DISCLOSURE_IDS.indexOf(section.id) === -1) return;
        var state = readDisclosureState();
        state[section.id] = section.open;
        writeDisclosureState(state);
      });
    });
    updateExpandAll();
    if (disclosureToolbar) disclosureToolbar.hidden = false;
    // A constraint validation failure inside a closed section opens it and
    // moves focus to the invalid control.
    document.addEventListener("invalid", function (event) {
      openDisclosureFor(event.target);
    }, true);
    // Fragment links (for example the settings section list) open a closed
    // disclosure that contains their target. Decoding is guarded so a
    // malformed fragment cannot break the rest of the script.
    function revealHashTarget(hash) {
      if (!hash || hash === "#") return;
      var id;
      try {
        id = decodeURIComponent(hash.slice(1));
      } catch (err) {
        return;
      }
      if (!id) return;
      var target = document.getElementById(id);
      if (!target) return;
      openDisclosureFor(target);
      if (typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ block: "start" });
      }
      if (target.matches("summary")) target.focus({ preventScroll: true });
    }
    document.addEventListener("click", function (event) {
      var link = event.target.closest("a[href^='#']");
      if (!link) return;
      revealHashTarget(link.getAttribute("href"));
    });
    window.addEventListener("hashchange", function () {
      revealHashTarget(window.location.hash);
    });
    if (window.location.hash) revealHashTarget(window.location.hash);
  }

  // Keep focused controls clear of the sticky action bar, on every page.
  document.addEventListener("focusin", function (event) {
    var el = event.target;
    var form = el && el.closest ? el.closest("form") : null;
    if (!form) return;
    var bar = form.querySelector(".sticky-actions");
    if (!bar || bar.contains(el)) return;
    var rect = el.getBoundingClientRect();
    var barRect = bar.getBoundingClientRect();
    if (rect.bottom > barRect.top && rect.top < barRect.bottom) {
      window.scrollBy(0, rect.bottom - barRect.top + 8);
    }
  });

  // ---- a filter or page-size choice applies at once -----------------------
  document.querySelectorAll("input[data-autosubmit-check]").forEach(function (box) {
    box.addEventListener("change", function () { if (box.form) box.form.submit(); });
  });
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () { if (select.form) select.form.submit(); });
  });

  // ---- table search-as-you-type ----------------------------------------
  document.querySelectorAll("[data-table-filter]").forEach(function (input) {
    var selector = input.getAttribute("data-table-filter");
    var table = document.querySelector(selector);
    if (!table) return;
    var empty = table.id === "entries-table" && document.getElementById("entry-no-match");
    var count = document.getElementById("entry-count");
    input.addEventListener("input", function () {
      var visible = 0;
      var q = normalize(input.value);
      var tokens = q.split(" ").filter(Boolean);
      table.querySelectorAll("tbody tr").forEach(function (row) {
        var haystack = row.getAttribute("data-search");
        if (haystack === null) return;
        var text = normalize(haystack);
        var match = !q || text.indexOf(q) !== -1 || (tokens.length > 0 && tokens.every(function (t) { return text.indexOf(t) !== -1; }));
        row.hidden = !match;
        if (match) visible++;
      });
      if (empty) {
        table.hidden = visible === 0;
        empty.hidden = visible !== 0;
        count.textContent = visible + (visible === 1 ? " entry" : " entries");
      }
    });
  });

  // ---- fields of the owner's own, on the Add page, the entry page and the edit page
  (function () {
    document.querySelectorAll("[data-add-custom-row]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var container = btn.closest(".custom-fields");
        // A row from this list, from the page's empty template, or from the type "Other".
        var template = container.querySelector("template");
        var row = container.querySelector(".custom-row") ||
          (template && template.content.querySelector(".custom-row")) ||
          document.querySelector(".custom-row");
        if (!row) return;
        var clone = row.cloneNode(true);
        clone.querySelectorAll("input, textarea, select").forEach(function (el) {
          el.disabled = false;
        });
        clone.querySelectorAll("input, textarea").forEach(function (el) { el.value = ""; });
        // A cloned row starts as a secret field again, whatever the row it
        // was cloned from.
        clone.querySelectorAll("select").forEach(function (el) { el.value = "secret"; });
        var generateBtn = clone.querySelector("[data-generate-row]");
        if (generateBtn) generateBtn.disabled = false;
        container.insertBefore(clone, btn);
        clone.querySelector("input").focus();
      });
    });

    // ---- custom rows: the generator only fills secret values -------------
    document.addEventListener("change", function (event) {
      var kindSelect = event.target.closest("[data-custom-kind]");
      if (!kindSelect) return;
      var row = kindSelect.closest(".custom-row");
      if (!row) return;
      var generateBtn = row.querySelector("[data-generate-row]");
      if (generateBtn) generateBtn.disabled = kindSelect.value !== "secret";
    });

    // ---- client-side password generator ----------------------------------
    // Local only: crypto.getRandomValues, no network, no storage. The fixed
    // 64-character alphabet makes byte modulo unbiased. It produces passwords,
    // not key material, and the server renders it only on fields the type
    // catalog marks suitable (never private keys, files, recovery codes or
    // freeform notes).
    var GENERATE_CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#$%&*+-";
    function generatePassword(length) {
      var bytes = new Uint8Array(length || 20);
      window.crypto.getRandomValues(bytes);
      var out = "";
      for (var i = 0; i < bytes.length; i++) out += GENERATE_CHARSET[bytes[i] % 64];
      return out;
    }
    var generatorSupported = !!(window.crypto && typeof window.crypto.getRandomValues === "function");

    function fillGenerated(target) {
      if (!target || !generatorSupported) return;
      target.value = generatePassword();
      target.dispatchEvent(new Event("input", { bubbles: true }));
      if (typeof target.focus === "function") target.focus();
    }

    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-generate-target]");
      if (btn) {
        fillGenerated(document.querySelector(btn.getAttribute("data-generate-target")));
        return;
      }
      var rowBtn = event.target.closest("[data-generate-row]");
      if (rowBtn) {
        var row = rowBtn.closest(".custom-row");
        if (row) fillGenerated(row.querySelector("textarea[name='custom_value']"));
      }
    });
    if (!generatorSupported) {
      document.querySelectorAll(".generate-btn").forEach(function (btn) {
        btn.disabled = true;
      });
    }
  })();

  // ---- entry form: type driven fields and secret heuristic --------------
  var catalogNode = document.getElementById("entry-types-data");
  var formStateNode = document.getElementById("entry-form-state");
  if (catalogNode && formStateNode) {
    var catalog = JSON.parse(catalogNode.textContent || "[]");
    var formState = JSON.parse(formStateNode.textContent || "{}");
    var catalogByName = {};
    catalog.forEach(function (t) { catalogByName[t.name] = t; });
    var typeSelect = document.getElementById("entry_type");
    var guidance = document.getElementById("type-guidance");
    var whoRadios = document.querySelectorAll("#entry-form input[name='who']");

    function setSectionEnabled(section, enabled) {
      section.hidden = !enabled;
      section.querySelectorAll("input, textarea, select").forEach(function (el) {
        el.disabled = !enabled;
      });
    }

    function applyType(typeName, setDefaults) {
      document.querySelectorAll(".fields-section[data-type]").forEach(function (section) {
        setSectionEnabled(section, section.getAttribute("data-type") === typeName);
      });
      var spec = catalogByName[typeName];
      if (guidance) guidance.textContent = spec ? (spec.guidance || "") : "";
      var ownerOnly = !!(spec && spec.default_modes && spec.default_modes.owner_only);
      if (!whoRadios.length) document.getElementById("entry-tokens").hidden = ownerOnly;
      var accessDisclosure = document.getElementById("disc-entry-access");
      if (accessDisclosure) accessDisclosure.hidden = ownerOnly;
      updateExpandAll();
      var modeHelp = document.getElementById("mode-help");
      if (modeHelp) modeHelp.hidden = ownerOnly;
      document.querySelectorAll("input[data-mode]").forEach(function (box) {
        var mode = box.getAttribute("data-mode");
        box.closest("label").hidden = ownerOnly && mode !== "owner_only";
        if (ownerOnly && mode !== "owner_only") {
          box.disabled = true;
          box.checked = false;
          return;
        }
        box.disabled = false;
        if (setDefaults && spec) {
          box.checked = !!spec.default_modes[mode];
        }
      });
      if (whoRadios.length) syncNewEntry(typeName, ownerOnly);
    }

    // ---- Add entry page: type tiles and "who can use it" -----------------
    // The select stays the real control. The tiles only set it.
    var tiles = document.querySelectorAll("[data-type-tile]");
    if (tiles.length && typeSelect) {
      document.getElementById("type-tiles").hidden = false;
      document.getElementById("type-choice").classList.add("visually-hidden");
      typeSelect.tabIndex = -1;
      tiles.forEach(function (tile) {
        tile.addEventListener("click", function () {
          typeSelect.value = tile.getAttribute("data-type-tile");
          typeSelect.dispatchEvent(new Event("change", { bubbles: true }));
        });
      });
    }
    function syncWho() {
      var chosen = document.querySelector("#entry-form input[name='who']:checked");
      var who = chosen ? chosen.value : "none";
      var tokenList = document.getElementById("entry-tokens");
      tokenList.hidden = who !== "chosen";
      var boxes = tokenList.querySelectorAll("input[type='checkbox']");
      var ticked = false;
      boxes.forEach(function (box) {
        box.disabled = who !== "chosen";
        if (box.checked) ticked = true;
      });
      document.getElementById("how-used").hidden = who === "none";
      whoRadios.forEach(function (radio) { radio.setCustomValidity(""); });
      var hub = document.querySelector("#entry-form input[name='modes'][value='hub']");
      var fetchBox = document.querySelector("#entry-form input[name='modes'][value='fetch']");
      if (who === "chosen" && !ticked) {
        chosen.setCustomValidity("Tick at least one tool, or choose No tools.");
      } else if (who !== "none" && !hub.checked && !fetchBox.checked) {
        chosen.setCustomValidity("Choose how the tools use this entry.");
      }
    }
    function syncNewEntry(typeName, ownerOnly) {
      tiles.forEach(function (tile) {
        tile.setAttribute("aria-pressed", String(tile.getAttribute("data-type-tile") === typeName));
      });
      document.getElementById("no-type-yet").hidden = !!typeName;
      document.getElementById("owner-type-note").hidden = !ownerOnly;
      var writes = document.getElementById("writes-choice");
      writes.hidden = typeName !== "api_key_or_token";
      writes.querySelector("input").disabled = writes.hidden;
      whoRadios.forEach(function (radio) {
        var closed = ownerOnly && radio.value !== "none";
        radio.disabled = closed;
        radio.closest("label").hidden = closed;
        if (ownerOnly && radio.value === "none") radio.checked = true;
      });
      syncWho();
    }
    if (whoRadios.length) {
      document.getElementById("step-access").addEventListener("change", syncWho);
    }

    if (typeSelect && typeSelect.tagName === "SELECT") {
      typeSelect.addEventListener("change", function () { applyType(typeSelect.value, true); });
      // A server-prepared draft (duplicate structure, or an error re-render)
      // carries its own mode/token state: do not override it with catalog
      // defaults on load.
      applyType(typeSelect.value || formState.entry_type, !formState.is_edit && !formState.draft);
    } else if (formState.entry_type) {
      // Edit page: the type control shows the friendly display name, so the
      // canonical type id comes from the form state. Guidance and the
      // owner-only hard limits must keep working from it.
      applyType(formState.entry_type, false);
    }

    var secretHints = /(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|bearer\s)/i;
    var secretValues = /(BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.)/;
    function looksSecret(label, value) {
      if (!value || !value.trim()) return false;
      if (secretValues.test(value)) return true;
      if (secretHints.test(label || "")) return true;
      var compact = value.replace(/\s+/g, "");
      if (compact.length >= 32 && /^[A-Za-z0-9+/=_-]+$/.test(compact)) {
        if (/[0-9]/.test(compact) && /[A-Z]/.test(compact) && /[a-z]/.test(compact)) return true;
      }
      return false;
    }
    function checkPlainField(input) {
      var wrapper = input.closest(".field");
      if (!wrapper) return;
      var warning = wrapper.querySelector(".secret-warning");
      if (!warning) return;
      warning.hidden = !looksSecret(input.getAttribute("data-field-label") || "", input.value);
    }
    document.querySelectorAll("[data-plain-field]").forEach(function (input) {
      input.addEventListener("input", function () { checkPlainField(input); });
      checkPlainField(input);
    });

    // ---- dirty-state tracking ---------------------------------------------
    // The native unload warning appears only while the entry form holds
    // unsaved changes. No field value, generated value or revealed value is
    // ever read into storage, attributes, logs or URLs here: the flag is a
    // boolean.
    var entryFormDirty = false;
    var markEntryFormDirty = function () { entryFormDirty = true; };
    var entryForm = document.getElementById("entry-form");
    if (entryForm) {
      entryForm.addEventListener("input", markEntryFormDirty, true);
      entryForm.addEventListener("change", markEntryFormDirty, true);
      // A generated value replaces the field content programmatically, which
      // fires no input event of its own beyond the dispatched one above; mark
      // dirty explicitly so generation always counts as a change.
      document.addEventListener("click", function (event) {
        if (event.target.closest("[data-generate-target], [data-generate-row]")) {
          markEntryFormDirty();
        }
      });
      entryForm.addEventListener("submit", function () {
        // A successful submit navigates; do not warn about leaving.
        entryFormDirty = false;
      });
      window.addEventListener("beforeunload", function (event) {
        if (!entryFormDirty) return;
        event.preventDefault();
        event.returnValue = "";
        return "";
      });
    }

    // ---- custom field ordering --------------------------------------------
    // Move up/down buttons reorder the custom field rows — existing ones and
    // rows typed into the add section alike — while declared type fields
    // never move. The hidden field_order input holds the complete custom
    // order after a move. Otherwise it stays blank, so adding or removing
    // fields without reordering preserves the stored positions.
    var fieldOrderInput = document.getElementById("field-order");
    var fieldOrderChanged = false;
    function moveableRows() {
      // Document order: existing custom rows precede the add-section rows.
      // Rows inside hidden type sections never participate, which scopes
      // Move to the currently selected type's fieldset on the create form.
      return Array.prototype.slice.call(
        document.querySelectorAll("#entry-form [data-move-row]")
      ).filter(function (row) {
        return !row.closest("[hidden]");
      });
    }
    function labeledCustomRows() {
      // The reorder sequence: custom rows that will exist after saving —
      // existing ones and labeled new rows. Blank template rows and rows
      // marked for removal are transparent to reordering.
      return moveableRows().filter(function (row) {
        var removeBox = row.querySelector(".remove-field input[type='checkbox']");
        if (removeBox && removeBox.checked) return false;
        var labelInput = row.querySelector("input[name='custom_label']");
        var label = labelInput
          ? labelInput.value.trim()
          : (row.getAttribute("data-custom-label") || "").trim();
        return !!label;
      });
    }
    function collectCustomOrder() {
      var labels = [];
      labeledCustomRows().forEach(function (row) {
        var labelInput = row.querySelector("input[name='custom_label']");
        labels.push(
          labelInput ? labelInput.value.trim() : row.getAttribute("data-custom-label")
        );
      });
      return labels;
    }
    function syncFieldOrder() {
      if (!fieldOrderInput || !fieldOrderChanged) return;
      fieldOrderInput.value = JSON.stringify(collectCustomOrder());
    }
    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-move-field]");
      if (!btn) return;
      var row = btn.closest("[data-move-row]");
      if (!row) return;
      var rows = labeledCustomRows();
      var index = rows.indexOf(row);
      if (index === -1) return;
      var targetIndex = btn.getAttribute("data-move-field") === "up" ? index - 1 : index + 1;
      if (targetIndex < 0 || targetIndex >= rows.length) return;
      var target = rows[targetIndex];
      if (btn.getAttribute("data-move-field") === "up") {
        // row takes target's place; crosses containers when needed.
        target.parentNode.insertBefore(row, target);
      } else {
        if (target.parentNode === row.parentNode) {
          target.parentNode.insertBefore(target, row);
        } else {
          target.parentNode.insertBefore(row, target.nextSibling);
        }
      }
      // Moving into a collapsed add section must reveal it: open every
      // disclosure around the moved row so it never disappears from view.
      openDisclosureFor(row);
      fieldOrderChanged = true;
      syncFieldOrder();
      markEntryFormDirty();
      // Focus returns to the Move control the owner used, so repeated
      // keyboard moves keep working from the same button.
      btn.focus({ preventScroll: true });
    });
    if (fieldOrderInput) {
      // Keep the order list complete as labels are typed or rows removed.
      entryForm.addEventListener("input", syncFieldOrder, true);
      entryForm.addEventListener("change", syncFieldOrder, true);
      entryForm.addEventListener("submit", syncFieldOrder);
    }
  }

  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) event.preventDefault();
    });
  });

  // ---- permission toggle buttons: guard against a double click --------
  document.querySelectorAll("form[data-grant-form]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector("button[type='submit']");
      if (button) button.disabled = true;
    });
  });
  // Re-enable toggles when a page is restored from browser history/bfcache.
  window.addEventListener("pageshow", function () {
    document.querySelectorAll("form[data-grant-form] button[type='submit']").forEach(function (b) {
      b.disabled = false;
    });
  });

  // ---- reveal secret ----------------------------------------------------
  // Concealing is the single invalidation point: an explicit Hide, the
  // automatic timeout and leaving the page all go through it, and each one
  // bumps the field's reveal generation. A slow response or a stale timer
  // can therefore never repopulate a value the owner has already hidden.
  var revealGenerations = new WeakMap();

  function concealSecret(target) {
    if (!target) return;
    target.textContent = target.getAttribute("data-secret-placeholder") || "";
    var row = target.closest(".value-row");
    if (!row) return;
    var copy = row.querySelector("[data-copy-target]");
    var hide = row.querySelector("[data-hide-secret]");
    var reveal = row.querySelector("[data-reveal-entry]");
    if (reveal) {
      revealGenerations.set(reveal, (revealGenerations.get(reveal) || 0) + 1);
      reveal.disabled = false;
    }
    if (copy) copy.disabled = true;
    if (hide) hide.disabled = true;
  }

  document.querySelectorAll("[data-reveal-entry]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-reveal-entry");
      var field = button.getAttribute("data-reveal-field");
      var target = document.querySelector(button.getAttribute("data-reveal-target"));
      if (!target) return;
      var row = button.closest(".value-row");
      var copy = row ? row.querySelector("[data-copy-target]") : null;
      var hide = row ? row.querySelector("[data-hide-secret]") : null;
      var generation = (revealGenerations.get(button) || 0) + 1;
      revealGenerations.set(button, generation);
      if (copy) copy.disabled = true;
      // Hide stays available while the fetch is pending so the owner can
      // conceal a value that has not arrived yet.
      if (hide) hide.disabled = false;
      button.disabled = true;
      target.textContent = "Revealing…";
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/reveal", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ field: field })
      })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          button.disabled = false;
          if (revealGenerations.get(button) !== generation) return;
          if (!result.resp.ok) {
            target.textContent = parseError(result.resp, result.data);
            if (hide) hide.disabled = true;
            return;
          }
          var value = result.data.value;
          if (result.data.value_encoding === "base64") {
            try {
              var binary = atob(value);
              var bytes = new Uint8Array(binary.length);
              for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
              value = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
            } catch (err) { /* keep base64 text */ }
          }
          target.textContent = value;
          if (copy) copy.disabled = !value;
          if (hide) hide.disabled = !value;
          window.setTimeout(function () {
            // Automatic conceal after two minutes, unless the owner has
            // concealed and revealed again in the meantime (generation moved).
            if (revealGenerations.get(button) === generation) {
              concealSecret(target);
            }
          }, 120000);
        })
        .catch(function (err) {
          button.disabled = false;
          if (revealGenerations.get(button) !== generation) return;
          target.textContent = err.message;
          if (hide) hide.disabled = true;
        });
    });
  });

  document.querySelectorAll("[data-hide-secret]").forEach(function (button) {
    button.addEventListener("click", function () {
      var target = document.querySelector(button.getAttribute("data-hide-secret"));
      if (!target) return;
      concealSecret(target);
    });
  });

  // Leaving the page conceals every revealed value immediately, including
  // the back/forward cache path, and invalidates any pending reveal.
  window.addEventListener("pagehide", function () {
    document.querySelectorAll("[data-secret-output]").forEach(function (target) {
      concealSecret(target);
    });
  });

  // ---- version history and restore --------------------------------------
  document.querySelectorAll("[data-versions-entry]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-versions-entry");
      var field = button.getAttribute("data-versions-field");
      var revision = button.getAttribute("data-expected-revision");
      var panel = document.querySelector(button.getAttribute("data-versions-target"));
      if (!panel) return;
      openDisclosureFor(panel);
      panel.textContent = "Loading version history…";
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/versions?field=" + encodeURIComponent(field))
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) {
            panel.textContent = parseError(result.resp, result.data);
            return;
          }
          panel.textContent = "";
          var fields = result.data.fields || [];
          if (!fields.length || !fields[0].versions.length) {
            panel.textContent = "No previous versions.";
            return;
          }
          fields[0].versions.forEach(function (version) {
            var row = document.createElement("div");
            row.className = "version-row";
            var label = document.createElement("span");
            label.textContent = "Version " + version.version + " · " + version.created_at;
            var valueSpan = document.createElement("code");
            valueSpan.textContent = "hidden";
            var showBtn = document.createElement("button");
            showBtn.type = "button";
            showBtn.className = "btn btn-secondary";
            showBtn.textContent = "Show";
            var decoded = version.value;
            if (version.value_encoding === "base64") {
              try {
                var bin = atob(decoded);
                var bytes = new Uint8Array(bin.length);
                for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
              } catch (err) { /* ignore */ }
            }
            var shown = false;
            showBtn.addEventListener("click", function () {
              shown = !shown;
              valueSpan.textContent = shown ? decoded : "hidden";
              showBtn.textContent = shown ? "Hide" : "Show";
            });
            var restoreBtn = document.createElement("button");
            restoreBtn.type = "button";
            restoreBtn.className = "btn btn-secondary";
            restoreBtn.textContent = "Restore this version";
            restoreBtn.addEventListener("click", function () {
              restoreBtn.disabled = true;
              gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/versions/restore", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ field_label: field, version: version.version, expected_revision: Number(revision) })
              })
                .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
                .then(function (res) {
                  if (!res.resp.ok) {
                    panel.textContent = parseError(res.resp, res.data);
                    restoreBtn.disabled = false;
                    return;
                  }
                  window.location.reload();
                });
            });
            row.appendChild(label);
            row.appendChild(valueSpan);
            row.appendChild(showBtn);
            row.appendChild(restoreBtn);
            panel.appendChild(row);
          });
        })
        .catch(function (err) { panel.textContent = err.message; });
    });
  });

  // ---- SSH actions ------------------------------------------------------
  function sshStatus(message) {
    var box = document.getElementById("ssh-action-output");
    if (box) box.textContent = message;
  }
  function showPublicKey(data) {
    var text = document.getElementById("ssh-public-key-text");
    var instruction = document.getElementById("ssh-instruction-text");
    var box = document.getElementById("ssh-public-key-box");
    if (text) text.textContent = data.public_key || "";
    if (instruction) instruction.textContent = data.copyable_instruction || "";
    [text, instruction].forEach(function (el) { if (el) el.hidden = !el.textContent; });
    if (box) box.hidden = false;
    if (data.public_key) {
      var summary = document.getElementById("ssh-public-key");
      if (summary) summary.textContent = "Fingerprint: " + (data.fingerprint || "") + ". Copy the public key and instruction below.";
      document.querySelectorAll("[data-expected-revision]").forEach(function (el) {
        if (data.revision && el.hasAttribute("data-expected-revision")) el.setAttribute("data-expected-revision", String(data.revision));
      });
    }
  }
  document.querySelectorAll("[data-ssh-generate]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-ssh-generate");
      sshStatus("Generating key…");
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/ssh/generate-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expected_revision: Number(button.getAttribute("data-expected-revision")) })
      })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) { sshStatus(parseError(result.resp, result.data)); return; }
          sshStatus("Key generated. Add the public key to the server.");
          showPublicKey(result.data);
        })
        .catch(function (err) { sshStatus(err.message); });
    });
  });
  document.querySelectorAll("[data-ssh-import]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-ssh-import");
      var textarea = document.querySelector(button.getAttribute("data-key-input"));
      var fileInput = document.querySelector(button.getAttribute("data-key-file"));
      var read = Promise.resolve(textarea ? textarea.value : "");
      if ((!textarea || !textarea.value) && fileInput && fileInput.files && fileInput.files[0]) {
        read = fileInput.files[0].text();
      }
      read.then(function (keyText) {
        sshStatus("Importing key…");
        return gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/ssh/import-key", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ expected_revision: Number(button.getAttribute("data-expected-revision")), private_key: keyText })
        });
      })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) { sshStatus(parseError(result.resp, result.data)); return; }
          if (textarea) textarea.value = "";
          if (fileInput) fileInput.value = "";
          sshStatus("Key imported. Add the public key to the server.");
          showPublicKey(result.data);
        })
        .catch(function (err) { sshStatus(err.message); });
    });
  });
  document.querySelectorAll("[data-ssh-test]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-ssh-test");
      sshStatus("Testing connection…");
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/ssh/test-connection", { method: "POST" })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) { sshStatus(parseError(result.resp, result.data)); return; }
          sshStatus("Verified at " + (result.data.verified_at || "now") + " · host key " + (result.data.host_key_fingerprint || "pinned"));
        })
        .catch(function (err) { sshStatus(err.message); });
    });
  });
  document.querySelectorAll("[data-ssh-hostkey]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-ssh-hostkey");
      sshStatus("Refreshing host key status…");
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/ssh/host-key")
        .then(function (resp) { return resp.json(); })
        .then(function (data) {
          sshStatus(JSON.stringify(data, null, 2));
        })
        .catch(function (err) { sshStatus(err.message); });
    });
  });
  document.querySelectorAll("[data-accept-host-key]").forEach(function (button) {
    button.addEventListener("click", function () {
      var entryId = button.getAttribute("data-accept-host-key");
      gphFetch("/api/v1/entries/" + encodeURIComponent(entryId) + "/ssh/accept-host-key", { method: "POST" })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) { sshStatus(parseError(result.resp, result.data)); return; }
          window.location.reload();
        });
    });
  });

  // ---- API-backed forms -------------------------------------------------
  function serializeForm(form) {
    var obj = {};
    var formData = new FormData(form);
    form.querySelectorAll("input[name], textarea[name], select[name]").forEach(function (el) {
      if (!el.name || el.disabled) return;
      if (el.type === "checkbox" && el.getAttribute("data-type") === "bool") {
        obj[el.name] = el.checked;
      }
    });
    formData.forEach(function (rawValue, key) {
      if (typeof rawValue !== "string") return;
      var el = form.querySelector('[name="' + key + '"]');
      if (el && el.type === "checkbox" && el.getAttribute("data-type") === "bool") return;
      // A blank is sent only when the owner cleared a saved, optional value.
      if (rawValue === "" && !(el && el.hasAttribute("data-clearable") && el.defaultValue)) return;
      if (key === "expected_revision" || el && el.type === "number") {
        obj[key] = Number(rawValue);
        return;
      }
      if (el && el.getAttribute("data-type") === "json") {
        obj[key] = JSON.parse(rawValue);
        return;
      }
      if (el && el.type === "checkbox") {
        obj[key] = true;
        return;
      }
      obj[key] = rawValue;
    });
    return obj;
  }

  document.querySelectorAll("form.api-form").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var endpoint = form.getAttribute("data-api-endpoint");
      var method = form.getAttribute("data-api-method") || "POST";
      var outputSel = form.getAttribute("data-output");
      var messageSel = form.getAttribute("data-message");
      var output = outputSel ? document.querySelector(outputSel) : null;
      var message = messageSel ? document.querySelector(messageSel) : null;
      function showMessage(text) {
        var target = message || output;
        if (!target) return;
        target.textContent = text;
        openDisclosureFor(target);
      }
      if (form.getAttribute("data-backup-restore") === "true") {
        var fd = new FormData();
        var fileEl = form.querySelector('input[type="file"]');
        if (fileEl && fileEl.files[0]) fd.append("file", fileEl.files[0]);
        ["password", "recovery_key"].forEach(function (k) {
          var el = form.querySelector('[name="' + k + '"]');
          if (el && el.value) fd.append(k, el.value);
        });
        // The required checkbox is the owner's confirmation; the explicit
        // field and header carry it to the API contract fail-closed.
        fd.append("confirm", "1");
        gphFetch(endpoint, { method: method, body: fd, headers: { "X-Backup-Confirm": "1" } })
          .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
          .then(function (result) {
            if (!result.resp.ok) { showMessage(parseError(result.resp, result.data)); return; }
            window.location.href = "/sign-in?notice=restored";
          })
          .catch(function (err) { showMessage(err.message); });
        return;
      }
      var payload;
      try {
        payload = serializeForm(form);
      } catch (err) {
        showMessage("Check the JSON fields: " + err.message);
        return;
      }
      showMessage("Working…");
      gphFetch(endpoint, {
        method: method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      })
        .then(function (resp) { return resp.json().then(function (data) { return { resp: resp, data: data }; }); })
        .then(function (result) {
          if (!result.resp.ok) {
            showMessage(parseError(result.resp, result.data));
            return;
          }
          if (output) {
            output.textContent = JSON.stringify(result.data, null, 2);
            openDisclosureFor(output);
          } else {
            showMessage("Saved.");
          }
          if (form.getAttribute("data-then")) {
            window.location.href = form.getAttribute("data-then");
            return;
          }
          if (form.getAttribute("data-reload") === "true") {
            window.setTimeout(function () { window.location.reload(); }, 250);
          }
        })
        .catch(function (err) { showMessage(err.message); });
    });
  });

  // attach-mode warning
  var attachSelect = document.querySelector("[data-attach-mode]");
  if (attachSelect) {
    var syncAttachChoice = function () {
      var warning = document.getElementById("query-warning");
      if (warning) warning.hidden = attachSelect.value !== "query";
      // Only the options that this choice needs. The hidden ones keep their saved values.
      document.querySelectorAll("[data-attach-for]").forEach(function (field) {
        field.hidden = field.getAttribute("data-attach-for") !== attachSelect.value;
      });
    };
    attachSelect.addEventListener("change", syncAttachChoice);
    syncAttachChoice();
  }

  // backup download
  var backupButton = document.querySelector("[data-download-backup]");
  if (backupButton) {
    backupButton.addEventListener("click", function () {
      var msg = document.getElementById("backup-message");
      if (msg) msg.textContent = "Preparing backup…";
      gphFetch("/api/v1/backup", { method: "GET" })
        .then(function (resp) {
          if (!resp.ok) {
            return resp.json().then(function (data) {
              throw new Error(parseError(resp, data));
            });
          }
          return resp.blob().then(function (blob) {
            var url = URL.createObjectURL(blob);
            var link = document.createElement("a");
            link.href = url;
            link.download = "giljo-aph-backup.gphbackup";
            document.body.appendChild(link);
            link.click();
            link.remove();
            window.setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
            if (msg) msg.textContent = "Download started. Check that your browser saved the encrypted file.";
          });
        })
        .catch(function (err) {
          if (!msg) return;
          msg.textContent = err.message;
          openDisclosureFor(msg);
        });
    });
  }
})();
