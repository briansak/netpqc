/* NetPQC risk matrix: search, status/pillar filters, sorting, row drill-downs,
 * heatmap cells that open a host's evidence, #host=<address> links,
 * "Copy transcript", and opening the collapsed evidence transcripts to print.
 * Shared by the dashboard and the standalone HTML report (works offline). The
 * report is complete without this script: drill-downs are rendered open and
 * collapsed here. */
(function () {
  "use strict";

  // Pill value -> status slugs it matches on the selected pillar.
  var PILL_STATUSES = {
    compliant: ["compliant"],
    transition: ["transition"],
    exposed: ["exposed", "legacy"],
  };

  function sortValue(group, index) {
    var row = group.rows[0];
    var cell = row && row.cells[index];
    if (!cell) return "";
    var value = cell.getAttribute("data-sort");
    return value === null ? cell.textContent.trim() : value;
  }

  function compare(a, b) {
    var x = Number(a);
    var y = Number(b);
    if (a !== "" && b !== "" && !isNaN(x) && !isNaN(y)) return x - y;
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
  }

  function sortTable(table, button) {
    var th = button.closest("th");
    var index = Number(button.getAttribute("data-sort-index"));
    var ascending = th.getAttribute("aria-sort") !== "ascending";
    table.querySelectorAll("thead th[aria-sort]").forEach(function (header) {
      header.setAttribute("aria-sort", "none");
    });
    th.setAttribute("aria-sort", ascending ? "ascending" : "descending");
    var groups = Array.prototype.slice.call(table.querySelectorAll("tbody.host"));
    groups.sort(function (a, b) {
      var order = compare(sortValue(a, index), sortValue(b, index));
      return ascending ? order : -order;
    });
    // Hosts that returned no data stay in their own group after the summary line.
    var live = groups.filter(function (group) { return !group.classList.contains("silent"); });
    var silent = groups.filter(function (group) { return group.classList.contains("silent"); });
    var summary = table.querySelector("tbody.silent-summary");
    live.forEach(function (group) {
      table.appendChild(group);
    });
    if (summary) table.appendChild(summary);
    silent.forEach(function (group) {
      table.appendChild(group);
    });
  }

  function setSilentOpen(table, open) {
    table.classList.toggle("silent-open", open);
    var toggle = table.querySelector("[data-silent-toggle]");
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
  }

  function setExpanded(button, expanded) {
    var row = document.getElementById(button.getAttribute("aria-controls"));
    if (!row) return;
    button.setAttribute("aria-expanded", String(expanded));
    row.hidden = !expanded;
    var group = button.closest("tbody");
    if (group) group.classList.toggle("is-open", expanded);
  }

  // Opens a host's drill-down and scrolls to one of its sections (or the host).
  function openHost(group, targetId) {
    var expand = group.querySelector("button.expand");
    if (expand) setExpanded(expand, true);
    group.hidden = false;
    var owner = group.closest("table");
    if (owner && group.classList.contains("silent")) setSilentOpen(owner, true);
    var target = (targetId && document.getElementById(targetId)) || group;
    target.scrollIntoView({ behavior: "smooth", block: "start" });
    if (target.classList.contains("panel")) {
      target.classList.add("is-target");
      window.setTimeout(function () {
        target.classList.remove("is-target");
      }, 1800);
    }
    var address = group.getAttribute("data-address");
    if (address && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", "#host=" + encodeURIComponent(address));
    }
  }

  function openFromHash(table) {
    var match = /^#host=(.+)$/.exec(window.location.hash || "");
    if (!match) return;
    var address = decodeURIComponent(match[1]);
    var groups = table.querySelectorAll("tbody.host");
    for (var i = 0; i < groups.length; i += 1) {
      if (groups[i].getAttribute("data-address") === address) {
        openHost(groups[i], null);
        return;
      }
    }
  }

  function copyText(text, button) {
    function done(ok) {
      var label = button.querySelector("[data-copy-label]") || button;
      var original = button.getAttribute("data-label") || label.textContent;
      button.setAttribute("data-label", original);
      label.textContent = ok ? "Copied" : "Copy failed";
      window.setTimeout(function () {
        label.textContent = original;
      }, 1500);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () {
        done(true);
      }, function () {
        done(false);
      });
      return;
    }
    // file:// and plain-http pages have no async clipboard API.
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.className = "sr-only";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (error) {
      ok = false;
    }
    document.body.removeChild(area);
    done(ok);
  }

  function enhanceTable(table) {
    if (table.getAttribute("data-enhanced")) return;
    table.setAttribute("data-enhanced", "1");
    table.querySelectorAll("button.expand").forEach(function (button) {
      setExpanded(button, false);
    });
    table.addEventListener("click", function (event) {
      var sort = event.target.closest("button.sort");
      if (sort && table.contains(sort)) {
        sortTable(table, sort);
        return;
      }
      var fold = event.target.closest("[data-silent-toggle]");
      if (fold && table.contains(fold)) {
        setSilentOpen(table, !table.classList.contains("silent-open"));
        return;
      }
      var heat = event.target.closest("button.heat");
      if (heat && table.contains(heat)) {
        openHost(heat.closest("tbody.host"), heat.getAttribute("data-open"));
        return;
      }
      var copy = event.target.closest("[data-copy-transcript]");
      if (copy && table.contains(copy)) {
        var source = copy.closest("[data-transcript]").querySelector(".transcript-text");
        copyText(source ? source.textContent : "", copy);
        return;
      }
      var row = event.target.closest("tr.host-row");
      if (!row || !table.contains(row)) return;
      // Let links, text selection and other controls in the row work normally.
      if (event.target.closest("a, input, select, details") && !event.target.closest("button.expand")) return;
      if (String(window.getSelection ? window.getSelection() : "").length) return;
      var expand = row.querySelector("button.expand");
      if (expand) setExpanded(expand, expand.getAttribute("aria-expanded") !== "true");
    });
    openFromHash(table);
  }

  function enhanceToolbar(toolbar) {
    if (toolbar.getAttribute("data-enhanced")) return;
    toolbar.setAttribute("data-enhanced", "1");
    var table = document.getElementById(toolbar.getAttribute("data-filter-for"));
    if (!table) return;
    var text = toolbar.querySelector("[data-filter-text]");
    var pillar = toolbar.querySelector("[data-filter-pillar]");
    var pills = Array.prototype.slice.call(toolbar.querySelectorAll("[data-filter-status]"));
    var count = toolbar.querySelector("[data-filter-count]");
    var expandAll = toolbar.querySelector("[data-expand-all]");
    var status = "";

    function matchesStatus(group, value) {
      if (!value) return true;
      if (value === "isolation") return group.getAttribute("data-isolation") === "1";
      var slug = group.getAttribute("data-status-" + (pillar ? pillar.value : "cnsa_approval"));
      return (PILL_STATUSES[value] || []).indexOf(slug) !== -1;
    }

    function apply() {
      var terms = (text ? text.value : "").toLowerCase().split(/\s+/).filter(Boolean);
      var groups = Array.prototype.slice.call(table.querySelectorAll("tbody.host"));
      var searched = groups.filter(function (group) {
        var haystack = group.getAttribute("data-search") || "";
        return terms.every(function (term) {
          return haystack.indexOf(term) !== -1;
        });
      });
      var shown = 0;
      var silentShown = 0;
      groups.forEach(function (group) {
        var match = searched.indexOf(group) !== -1 && matchesStatus(group, status);
        group.hidden = !match;
        if (match) shown += 1;
        if (match && group.classList.contains("silent")) silentShown += 1;
      });
      // A search that finds a silent host shows it; the summary line follows the filters.
      var summary = table.querySelector("tbody.silent-summary");
      if (summary) summary.hidden = silentShown === 0;
      if (terms.length && silentShown) setSilentOpen(table, true);
      pills.forEach(function (pill) {
        var value = pill.getAttribute("data-filter-status");
        var badge = pill.querySelector("[data-pill-count]");
        if (badge) {
          badge.textContent = String(searched.filter(function (group) {
            return matchesStatus(group, value);
          }).length);
        }
      });
      if (count) {
        count.textContent =
          shown === groups.length ? groups.length + " hosts" : shown + " of " + groups.length + " hosts";
      }
    }

    pills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        status = pill.getAttribute("data-filter-status");
        pills.forEach(function (other) {
          other.setAttribute("aria-pressed", String(other === pill));
        });
        apply();
      });
    });
    if (text) text.addEventListener("input", apply);
    if (pillar) pillar.addEventListener("change", apply);
    if (expandAll) {
      expandAll.addEventListener("click", function () {
        var expand = expandAll.getAttribute("data-state") !== "open";
        var folded = !table.classList.contains("silent-open");
        table.querySelectorAll("tbody.host:not([hidden]) button.expand").forEach(function (button) {
          if (folded && button.closest("tbody.silent")) return;
          setExpanded(button, expand);
        });
        expandAll.setAttribute("data-state", expand ? "open" : "closed");
        expandAll.textContent = expand ? "Collapse all" : "Expand all";
      });
    }
  }

  function enhance(root) {
    var scope = root || document;
    scope.querySelectorAll("table[data-sortable]").forEach(enhanceTable);
    scope.querySelectorAll("[data-filter-for]").forEach(enhanceToolbar);
  }

  window.NetPQC = { enhance: enhance };

  function init() {
    document.querySelectorAll("[data-print]").forEach(function (button) {
      button.addEventListener("click", function () {
        window.print();
      });
    });
    enhance(document);
    // Evidence transcripts are collapsed on screen; a printed report should carry them.
    var reopened = [];
    window.addEventListener("beforeprint", function () {
      document.querySelectorAll("details[data-evidence]:not([open])").forEach(function (node) {
        node.setAttribute("open", "");
        reopened.push(node);
      });
    });
    window.addEventListener("afterprint", function () {
      reopened.splice(0).forEach(function (node) {
        node.removeAttribute("open");
      });
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
