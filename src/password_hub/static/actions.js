// Owner UI only. Access decisions, grants and one-time credentials belong to the server.
(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const quick = byId("quick-entry");
  if (!quick) return;

  function openDrawer(id) {
    const next = byId(id);
    if (!next || !next.matches("dialog.drawer")) return;
    const current = document.querySelector("dialog.drawer[open]");
    if (current?.id === "private-token") return;
    if (current !== next) {
      current?.close();
      next.showModal();
    }
    next.querySelector(".drawer-content").scrollTop = 0;
    next.querySelector("h2").focus({preventScroll: true});
  }

  document.querySelectorAll("[data-drawer]").forEach(link => {
    link.addEventListener("click", event => {
      event.preventDefault();
      openDrawer(link.dataset.drawer);
    });
  });
  document.querySelectorAll("[data-close]").forEach(button => {
    button.addEventListener("click", () => button.closest("dialog").close());
  });

  // The compact form posts exactly the fields understood by the advanced editor.
  // A hidden fieldset must be disabled too, or its values would still be submitted.
  const manual = byId("quick-manual");
  const type = manual.elements.entry_type;
  const who = byId("quick-who");
  const agents = byId("quick-agents");
  function syncAudience() {
    const mode = type.selectedOptions[0].dataset.mode;
    who.disabled = mode === "owner_only";
    if (who.disabled) who.value = "owner";
    const owner = who.value === "owner";
    const selected = who.value === "selected";
    manual.elements.modes.value = owner ? "owner_only" : mode;
    manual.elements.token_scope.value = who.value === "all" ? "all_active" : "selected_only";
    agents.disabled = agents.hidden = !selected;
    who.setCustomValidity(selected && !agents.querySelector("input:enabled:checked")
      ? "Select an eligible agent or choose Only me." : "");
    byId("quick-explanation").textContent = owner
      ? "Agents can’t use or edit this entry."
      : "Allowed agents can read descriptions and plain fields. " + (mode === "hub"
        ? "The hub performs operations using the secret."
        : "They can request a one-time link to fetch the secret.");
  }
  function syncType() {
    manual.querySelectorAll("[data-fields]").forEach(group => {
      group.disabled = group.hidden = group.dataset.fields !== type.value;
      if (group.disabled) {
        group.querySelectorAll("input:not([type=hidden]), textarea").forEach(el => el.value = "");
      }
    });
    who.value = "owner";
    agents.querySelectorAll("input").forEach(el => el.checked = false);
    syncAudience();
  }
  function entryTab(tab) {
    manual.hidden = tab !== "manual";
    byId("quick-agent").hidden = tab !== "agent";
    quick.querySelectorAll("[data-entry-tab]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.entryTab === tab));
    });
  }
  quick.querySelectorAll("[data-entry-tab]").forEach(button => {
    button.addEventListener("click", () => entryTab(button.dataset.entryTab));
  });
  type.addEventListener("change", syncType);
  who.addEventListener("change", syncAudience);
  agents.addEventListener("change", syncAudience);
  function clearEntry() {
    manual.reset();
    type.value = "other";
    const error = manual.querySelector("[role=alert]");
    if (error) error.hidden = true;
    syncType();
    entryTab("manual");
  }
  quick.addEventListener("close", clearEntry);
  window.addEventListener("pagehide", clearEntry);
  syncType();
  if (manual.querySelector("[role=alert]")) openDrawer("quick-entry");

  const search = byId("token-search");
  if (!search) return;
  const rows = [...document.querySelectorAll(".token-list [data-token-id]")];
  const filters = document.querySelectorAll("[data-status]");
  const more = byId("all-tokens");
  let status = "active";
  let expanded = false;
  function filterTokens() {
    const query = search.value.trim().toLowerCase();
    let matches = 0;
    for (const row of rows) {
      const match = row.dataset.state === status &&
        row.cells[0].textContent.toLowerCase().includes(query);
      row.hidden = !match || (!expanded && matches >= 3);
      if (match) matches++;
    }
    const firstVisit = !matches && !query && status === "active";
    document.querySelector(".token-list").hidden = !matches;
    document.querySelector(".token-empty").hidden = !firstVisit;
    byId("token-no-results").hidden = firstVisit || matches > 0;
    byId("token-no-results").textContent = query ? "No matching tokens." : "No revoked tokens.";
    more.hidden = matches <= 3;
    more.textContent = expanded ? "Show fewer" : `Show all ${matches} tokens`;
    more.setAttribute("aria-expanded", String(expanded));
    filters.forEach(b => b.setAttribute("aria-pressed", String(status === b.dataset.status)));
  }
  filters.forEach(button => button.addEventListener("click", () => {
    status = button.dataset.status;
    search.value = "";
    expanded = false;
    filterTokens();
  }));
  more.addEventListener("click", () => {
    expanded = !expanded;
    filterTokens();
  });
  search.addEventListener("input", () => {
    expanded = false;
    filterTokens();
  });
  filterTokens();
  for (const time of document.querySelectorAll(".token-list time")) {
    const minutes = Math.floor((Date.now() - Date.parse(time.dateTime)) / 60000);
    if (minutes >= 0 && minutes < 1440) {
      time.textContent = minutes < 1 ? "Just now" : minutes < 60
        ? `${minutes} min ago` : `${Math.floor(minutes / 60)} hr ago`;
    }
  }

  const prompts = byId("harness-select");
  const client = byId("client-select");
  const tokenName = byId("token-name");
  const form = tokenName.form;
  const usedNames = new Set(rows.filter(row => row.dataset.state === "active")
    .map(row => row.querySelector("[data-token-name]").textContent.trim().toLowerCase()));
  function checkName() {
    tokenName.setCustomValidity(usedNames.has(tokenName.value.trim().toLowerCase())
      ? "Give this installation a distinct name, such as Codex on my laptop." : "");
  }
  tokenName.addEventListener("input", checkName);
  const providers = [...document.querySelectorAll("[data-client]")];
  function syncMark(select) {
    const provider = providers.find(button => button.dataset.client === select.value);
    if (provider) {
      select.closest(".agent-id").querySelector("[data-agent-mark]")
        .replaceChildren(provider.querySelector(".agent-mark").cloneNode(true));
    }
  }
  prompts.addEventListener("change", () => syncMark(prompts));
  let destination;
  document.querySelectorAll("[data-choose]").forEach(link => {
    link.addEventListener("click", event => {
      event.preventDefault();
      destination = link.dataset.choose;
      byId("start-prompt").hidden = destination !== "create";
      byId("choose-client").querySelector("small").textContent =
        destination === "create" ? "Create a token" : "Connect an agent";
      openDrawer("choose-client");
    });
    if (link.matches("button")) link.disabled = false;
  });
  function promptTab(tab) {
    byId("setup-panel").hidden = tab !== "setup";
    byId("behavior-panel").hidden = tab !== "behavior";
    document.querySelectorAll("[data-prompt]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.prompt === tab));
    });
  }
  document.querySelectorAll("[data-prompt]").forEach(button => {
    button.addEventListener("click", () => promptTab(button.dataset.prompt));
  });
  promptTab("setup");
  function updateDraft() {
    const count = form.querySelectorAll("[name=grants]:checked").length;
    byId("grant-summary").textContent = count ? `${count} on` : "All off";
    const full = form.elements.entry_scope.value === "all_active";
    const selected = form.querySelectorAll("[name=entry_limit]:checked").length;
    byId("scope-help").textContent = full
      ? "Includes future entries that allow this token. Owner-only secrets stay private."
      : selected ? `${selected} selected. Each entry must also allow this token.`
      : "Connection only. To use entries you’ll add later, choose all eligible entries and allow this token when saving each one.";
  }
  form.addEventListener("change", updateDraft);
  updateDraft();
  function startToken(name) {
    form.reset();
    client.value = name;
    syncMark(client);
    tokenName.value = name;
    for (let i = 2; usedNames.has(tokenName.value.toLowerCase()); i++) {
      tokenName.value = `${name} ${i}`;
    }
    checkName();
    form.querySelectorAll("input[type=checkbox]").forEach(box => box.checked = false);
    form.elements.entry_scope.value = "selected_only";
    byId("disc-token-scope").open = true;
    byId("disc-token-grants").open = false;
    const oldError = form.querySelector("[role=alert]");
    if (oldError) oldError.hidden = true;
    form.querySelector("[name=entry_scope]:checked").dispatchEvent(new Event("change", {bubbles:true}));
    openDrawer("create");
  }
  client.addEventListener("change", () => startToken(client.value));
  byId("from-prompt").addEventListener("click", () => startToken(prompts.value));
  function showPrompts(name, tab) {
    prompts.value = name;
    prompts.dispatchEvent(new Event("change"));
    promptTab(tab);
    openDrawer("prompts");
  }
  providers.forEach(button => {
    button.addEventListener("click", () => {
      const name = button.dataset.client;
      if (destination === "create") startToken(name);
      else showPrompts(name, "setup");
    });
  });
  const privatePanel = byId("private-token");
  if (privatePanel) {
    const value = byId("raw-agent-token");
    const finish = byId("finish-token");
    const saved = byId("token-saved");
    const show = byId("show-token");
    function reveal(visible) {
      value.classList.toggle("masked", !visible);
      value.setAttribute("aria-hidden", String(!visible));
      show.textContent = visible ? "Hide" : "Show";
      show.setAttribute("aria-pressed", String(visible));
    }
    reveal(false);
    show.addEventListener("click", () => reveal(value.classList.contains("masked")));
    saved.addEventListener("change", () => finish.disabled = !saved.checked);
    privatePanel.addEventListener("cancel", event => event.preventDefault());
    // Discard the one-time value before leaving, including a back/forward cache restore.
    window.addEventListener("pagehide", () => privatePanel.remove());
    finish.addEventListener("click", () => {
      if (!saved.checked) return;
      privatePanel.remove();
      // A fragment alone would leave the POST in history and skip the GET.
      location.replace("/tokens?usage=" + encodeURIComponent(prompts.value));
    });
    openDrawer("private-token");
  } else if (byId("create").querySelector("[role=alert]")) {
    openDrawer("create");
  } else if (new URLSearchParams(location.search).has("usage")) {
    const name = new URLSearchParams(location.search).get("usage");
    if ([...prompts.options].some(option => option.value === name)) showPrompts(name, "behavior");
    history.replaceState(null, "", "/tokens");
  } else if (location.hash.startsWith("#manage-")) {
    openDrawer(location.hash.slice(1));
    history.replaceState(null, "", location.pathname + location.search);
  }
})();
