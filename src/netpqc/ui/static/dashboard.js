/* NetPQC dashboard: API key handling, scan selector and history (/scans/{id}),
 * the New Scan modal (with "Pull hosts from IPAM"), the Connect IPAM modal, the Updates
 * modal (check for a newer release, update a git checkout), environments (groups of scans
 * reported together), exports,
 * and live progress over SSE (read with
 * fetch, because EventSource cannot send the X-API-Key header). Data is inserted
 * with textContent only; the one HTML insertion is the report panel, which the
 * server renders with every value escaped. */
(function () {
  "use strict";

  var KEY_STORAGE = "netpqc-api-key";
  var MAX_RECONNECTS = 5;
  var state = {
    key: readKey(),
    watch: null,
    current: null,
    scans: [],
    environments: [],
    // The environment on screen (its id), or null when a scan is on screen.
    environment: null,
    // True while the management screen of that environment is on screen.
    manage: false,
    keyWaiters: [],
    filters: [],
    ipam: [],
    pulled: {},
    update: null,
  };
  var KIND_LABELS = { netbox: "NetBox", nautobot: "Nautobot" };

  function readKey() {
    try {
      return window.sessionStorage.getItem(KEY_STORAGE) || "";
    } catch (err) {
      return "";
    }
  }

  function storeKey(value) {
    state.key = value;
    try {
      if (value) window.sessionStorage.setItem(KEY_STORAGE, value);
      else window.sessionStorage.removeItem(KEY_STORAGE);
    } catch (err) {
      /* the key then lives in memory only */
    }
  }

  // `netpqc serve` opens /#key=<key>. A fragment is never sent to the server; keep the
  // key in this tab's sessionStorage and take it out of the address bar and history entry.
  function adoptKeyFromFragment() {
    var params = new URLSearchParams(window.location.hash.slice(1));
    var key = params.get("key");
    if (key === null) return;
    params.delete("key");
    var rest = params.toString();
    var clean = window.location.pathname + window.location.search + (rest ? "#" + rest : "");
    window.history.replaceState(window.history.state, "", clean);
    if (key) storeKey(key);
  }
  adoptKeyFromFragment();

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (name) {
      var value = attrs[name];
      if (value === null || value === undefined || value === false) return;
      if (name === "text") node.textContent = String(value);
      else node.setAttribute(name, value === true ? "" : String(value));
    });
    (children || []).forEach(function (child) {
      if (child === null || child === undefined) return;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    });
    return node;
  }

  function badge(text, className) {
    return el("span", { class: "badge " + (className || ""), text: text });
  }

  function tag(text) {
    return el("span", { class: "tag", text: text });
  }

  var toastTimer = null;
  function toast(message, isError) {
    var node = $("toast");
    node.textContent = message;
    node.className = "toast" + (isError ? " error" : "");
    node.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () {
      node.hidden = true;
    }, isError ? 9000 : 4500);
  }

  function setLive(mode, text) {
    $("live").setAttribute("data-state", mode);
    $("live-text").textContent = text;
  }

  function formatTime(value) {
    if (!value) return "";
    var date = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : value + "Z");
    return isNaN(date.getTime()) ? value : date.toLocaleString();
  }

  /* -- API ------------------------------------------------------------------------ */

  function ApiError(status, message) {
    this.status = status;
    this.message = message;
  }

  function errorMessage(body, status) {
    if (body && typeof body.detail === "string") return body.detail;
    if (body && Array.isArray(body.detail)) {
      return body.detail
        .map(function (item) {
          var where = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
          return (where ? where + ": " : "") + item.msg;
        })
        .join("; ");
    }
    return "Request failed (HTTP " + status + ")";
  }

  function askForKey(reason) {
    var dialog = $("key-dialog");
    $("key-reason").textContent = reason || "This server requires an API key.";
    $("key-input").value = state.key;
    if (!dialog.open) {
      dialog.returnValue = "";
      dialog.showModal();
    }
    setLive("auth", "API key required");
    return new Promise(function (resolve) {
      state.keyWaiters.push(resolve);
    });
  }

  async function request(path, options, retried) {
    var opts = Object.assign({ cache: "no-store" }, options || {});
    opts.headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    if (state.key) opts.headers["X-API-Key"] = state.key;
    var response = await fetch(path, opts);
    if (response.status === 401 && !retried) {
      var saved = await askForKey(state.key ? "That API key was rejected." : null);
      if (saved) return request(path, options, true);
    }
    if (!response.ok) {
      var body = null;
      try {
        body = await response.json();
      } catch (err) {
        body = null;
      }
      throw new ApiError(response.status, errorMessage(body, response.status));
    }
    return response;
  }

  async function postJson(path, body) {
    var response = await request(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return response.json();
  }

  /* -- scans and the report panel ------------------------------------------------ */

  function scanLabel(scan) {
    var note = scan.description
      ? " · " + (scan.description.length > 40 ? scan.description.slice(0, 40) + "…" : scan.description)
      : "";
    return "#" + scan.id + note + " · " + scan.status + " · " + scan.host_count + " hosts · " + formatTime(scan.created_at);
  }

  function environmentLabel(environment) {
    return (
      environment.name +
      " · " +
      environment.scan_ids.length +
      " scans · " +
      environment.host_count +
      " hosts"
    );
  }

  async function loadScans() {
    var select = $("scan-select");
    try {
      state.scans = await (await request("/scans?limit=50")).json();
    } catch (err) {
      select.replaceChildren(el("option", { value: "", text: "Scans unavailable" }));
      if (!(err instanceof ApiError && err.status === 401)) setLive("error", err.message || String(err));
      return [];
    }
    try {
      state.environments = await (await request("/environments")).json();
    } catch (err) {
      state.environments = [];
    }
    if (!state.scans.length && !state.environments.length) {
      select.replaceChildren(el("option", { value: "", text: "No scans yet" }));
      select.disabled = true;
      return [];
    }
    var known = state.scans.some(function (scan) {
      return scan.id === state.current;
    });
    var groups = [];
    if (state.environments.length) {
      groups.push(
        el(
          "optgroup",
          { label: "Environments" },
          state.environments.map(function (environment) {
            return el("option", { value: "env:" + environment.id, text: environmentLabel(environment) });
          })
        )
      );
    }
    var scanOptions = (state.current && !known && !state.environment
      ? [el("option", { value: state.current, text: "#" + state.current })]
      : []
    ).concat(
      state.scans.map(function (scan) {
        return el("option", { value: scan.id, text: scanLabel(scan) });
      })
    );
    if (scanOptions.length) groups.push(el("optgroup", { label: "Scans" }, scanOptions));
    select.replaceChildren.apply(select, groups);
    if (state.environment) select.value = "env:" + state.environment;
    else if (state.current) select.value = String(state.current);
    select.disabled = false;
    if ($("live").getAttribute("data-state") !== "live") setLive("idle", "Idle");
    return state.scans;
  }

  function scanById(id) {
    return state.scans.filter(function (scan) {
      return scan.id === id;
    })[0];
  }

  // The one HTML insertion in this file: a panel the server rendered with every value escaped.
  function showPanel(html) {
    var slot = $("report-slot");
    var template = document.createElement("template");
    template.innerHTML = html;
    slot.replaceChildren(template.content);
    if (window.NetPQC) window.NetPQC.enhance(slot);
  }

  async function selectScan(scanId, push) {
    state.current = scanId;
    state.environment = null;
    state.manage = false;
    $("scan-select").value = String(scanId);
    $("export-button").disabled = false;
    if (push && window.location.pathname !== "/scans/" + scanId) {
      window.history.pushState({ scanId: scanId }, "", "/scans/" + scanId);
    }
    var slot = $("report-slot");
    try {
      showPanel(await (await request("/ui/scans/" + scanId + "/panel", { headers: { Accept: "text/html" } })).text());
      document.title = "NetPQC — scan #" + scanId;
    } catch (err) {
      slot.replaceChildren(el("div", { class: "card placeholder" }, [el("p", { text: err.message || String(err) })]));
      if (err instanceof ApiError && err.status === 404) $("export-button").disabled = true;
    }
    var scan = scanById(scanId);
    if (scan && (scan.status === "pending" || scan.status === "running")) watch(scanId);
  }

  // An environment has no single scan: its page is the combined report and the scans in it.
  // Scans can still be watched in the background; only the report on screen changes.
  async function selectEnvironment(environmentId) {
    state.current = null;
    state.environment = environmentId;
    state.manage = false;
    $("scan-select").value = "env:" + environmentId;
    $("export-button").disabled = false;
    if (window.location.pathname !== "/") window.history.pushState({ environmentId: environmentId }, "", "/");
    var slot = $("report-slot");
    try {
      var html = await (await request("/ui/environments/" + environmentId + "/panel", { headers: { Accept: "text/html" } })).text();
      if (state.environment !== environmentId || state.manage) return; // the user has moved on
      showPanel(html);
      document.title = "NetPQC — " + environmentName(environmentId);
    } catch (err) {
      if (state.environment !== environmentId || state.manage) return;
      slot.replaceChildren(el("div", { class: "card placeholder" }, [el("p", { text: err.message || String(err) })]));
    }
  }

  function environmentName(environmentId) {
    var environment = state.environments.filter(function (item) {
      return item.id === environmentId;
    })[0];
    return environment ? environment.name : "environment #" + environmentId;
  }

  // Show or hide the rows of a scan table that do not match the filter box above it.
  function applyFilter(input) {
    var needle = input.value.trim().toLowerCase();
    var body = $(input.getAttribute("data-env-filter"));
    if (!body) return;
    body.querySelectorAll("tr").forEach(function (row) {
      row.hidden = needle !== "" && (row.getAttribute("data-filter-text") || "").indexOf(needle) === -1;
    });
  }

  // The management screen of an environment: details, its scans, and scans to add.
  async function showManage(environmentId) {
    var filters = {};
    document.querySelectorAll("[data-env-filter]").forEach(function (input) {
      filters[input.getAttribute("data-env-filter")] = input.value;
    });
    state.current = null;
    state.environment = environmentId;
    state.manage = true;
    $("scan-select").value = "env:" + environmentId;
    // The management screen has no report to export; the report view does.
    $("export-button").disabled = true;
    if (window.location.pathname !== "/") window.history.pushState({ environmentId: environmentId }, "", "/");
    try {
      var html = await (await request("/ui/environments/" + environmentId + "/manage", { headers: { Accept: "text/html" } })).text();
      if (state.environment !== environmentId || !state.manage) return;
      showPanel(html);
      document.querySelectorAll("[data-env-filter]").forEach(function (input) {
        var saved = filters[input.getAttribute("data-env-filter")];
        if (saved) {
          input.value = saved;
          applyFilter(input);
        }
      });
      document.title = "NetPQC — manage " + environmentName(environmentId);
    } catch (err) {
      if (state.environment !== environmentId || !state.manage) return;
      $("report-slot").replaceChildren(
        el("div", { class: "card placeholder" }, [el("p", { text: err.message || String(err) })])
      );
    }
  }

  async function refreshEnvironment(environmentId) {
    await loadScans();
    if (state.environment !== environmentId) return;
    if (state.manage) await showManage(environmentId);
    else await selectEnvironment(environmentId);
  }

  function patchJson(path, body) {
    return request(path, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  async function saveEnvironment(form) {
    var id = Number(form.getAttribute("data-env-edit"));
    var name = form.elements.name.value.trim();
    if (!name) {
      form.elements.name.focus();
      toast("Give the environment a name.", true);
      return;
    }
    setBusy(form, true);
    try {
      await patchJson("/environments/" + id, { name: name, description: form.elements.description.value.trim() });
      toast("Environment saved.");
      await refreshEnvironment(id);
    } catch (err) {
      toast(err.message || String(err), true);
    } finally {
      setBusy(form, false);
    }
  }

  // The actions of the environment screens (see ui/templates/environment_manage.html and
  // the Manage button of the environment report).
  async function environmentAction(button) {
    try {
      if (button.hasAttribute("data-env-manage")) {
        await showManage(Number(button.getAttribute("data-env-manage")));
      } else if (button.hasAttribute("data-env-back")) {
        await selectEnvironment(Number(button.getAttribute("data-env-back")));
      } else if (button.hasAttribute("data-scan-describe")) {
        var describedId = button.getAttribute("data-scan-describe");
        var field = $("scan-desc-" + describedId);
        await patchJson("/scans/" + describedId, { description: field.value.trim() });
        toast("Description of scan #" + describedId + " saved.");
        await loadScans(); // the picker shows descriptions
      } else if (button.hasAttribute("data-env-remove")) {
        var environmentId = button.getAttribute("data-env-id");
        var scanId = button.getAttribute("data-env-remove");
        await request("/environments/" + environmentId + "/scans/" + scanId, { method: "DELETE" });
        toast("Scan #" + scanId + " removed from the environment.");
        await refreshEnvironment(Number(environmentId));
      } else if (button.hasAttribute("data-env-add")) {
        var target = button.getAttribute("data-env-add");
        var added = button.getAttribute("data-scan");
        await request("/environments/" + target + "/scans/" + added, { method: "PUT" });
        toast("Scan #" + added + " added.");
        await refreshEnvironment(Number(target));
      } else {
        var id = button.getAttribute("data-env-delete");
        var name = button.getAttribute("data-env-name");
        if (!window.confirm("Delete the environment \u201c" + name + "\u201d?\n\nIts scans are kept; they just belong to no environment.")) return;
        await request("/environments/" + id, { method: "DELETE" });
        state.environment = null;
        state.manage = false;
        toast("Environment deleted.");
        await loadScans();
        $("report-slot").replaceChildren(
          el("div", { class: "card placeholder" }, [el("p", { text: "Environment deleted. Pick a scan or environment above." })])
        );
        document.title = "NetPQC";
      }
    } catch (err) {
      toast(err.message || String(err), true);
    }
  }

  function renderEnvironments() {
    var list = $("env-list");
    if (!state.environments.length) {
      list.replaceChildren(el("li", { class: "muted", text: "No environments yet." }));
      return;
    }
    list.replaceChildren.apply(
      list,
      state.environments.map(function (environment) {
        return el("li", { class: "env-row" }, [
          el("span", { class: "env-name", text: environment.name }),
          el("span", { class: "muted", text: environment.scan_ids.length + " scans · " + environment.host_count + " hosts" }),
          environment.description ? el("span", { class: "hint", text: environment.description }) : null,
          el("button", { type: "button", class: "btn", "data-env-open": environment.id, text: "Open" }),
          el("button", { type: "button", class: "btn ghost", "data-env-manage-open": environment.id, text: "Manage" }),
        ]);
      })
    );
  }

  async function openEnvironments() {
    await loadScans();
    renderEnvironments();
    $("env-dialog").showModal();
  }

  async function submitEnvironment(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var name = form.elements.name.value.trim();
    if (!name) {
      form.elements.name.focus();
      toast("Give the environment a name.", true);
      return;
    }
    setBusy(form, true);
    try {
      var created = await postJson("/environments", {
        name: name,
        description: form.elements.description.value.trim(),
      });
      form.reset();
      $("env-dialog").close();
      await loadScans();
      await selectEnvironment(created.id);
      toast("Environment “" + created.name + "” created. Start a scan into it or add one from its page.");
    } catch (err) {
      toast(err.message || String(err), true);
    } finally {
      setBusy(form, false);
    }
  }

  // The environment choice in New Scan: the environment on screen is preselected.
  function fillEnvironmentChoice() {
    var select = $("manual-environment");
    var options = [el("option", { value: "", text: "None" })].concat(
      state.environments.map(function (environment) {
        return el("option", { value: environment.id, text: environment.name });
      })
    );
    select.replaceChildren.apply(select, options);
    select.value = state.environment ? String(state.environment) : "";
  }

  function filenameFrom(response, fallback) {
    var match = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") || "");
    return match ? match[1] : fallback;
  }

  async function download(format) {
    // A scan or an environment: the same formats, from the matching report route.
    var path = state.environment
      ? "/environments/" + state.environment
      : state.current
        ? "/scans/" + state.current
        : null;
    if (!path) return;
    var stem = state.environment ? "netpqc-environment-" + state.environment : "netpqc-scan-" + state.current;
    try {
      var response = await request(path + "/report?format=" + encodeURIComponent(format));
      var url = URL.createObjectURL(await response.blob());
      var link = el("a", { href: url, download: filenameFrom(response, stem + "." + format) });
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1000);
    } catch (err) {
      toast(err.message || String(err), true);
    }
  }

  /* -- live progress (SSE) --------------------------------------------------------- */

  function parseEvent(block) {
    var event = { type: "message", data: null };
    var data = [];
    block.split("\n").forEach(function (line) {
      if (!line || line.charAt(0) === ":") return;
      var colon = line.indexOf(":");
      var name = colon === -1 ? line : line.slice(0, colon);
      var value = colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, "");
      if (name === "event") event.type = value;
      else if (name === "data") data.push(value);
    });
    if (!data.length) return null;
    try {
      event.data = JSON.parse(data.join("\n"));
    } catch (err) {
      return null;
    }
    return event;
  }

  async function readStream(body, onEvent) {
    var reader = body.getReader();
    var decoder = new TextDecoder();
    var buffer = "";
    for (;;) {
      var chunk = await reader.read();
      if (chunk.done) return false;
      buffer += decoder.decode(chunk.value, { stream: true }).replace(/\r\n?/g, "\n");
      var end;
      while ((end = buffer.indexOf("\n\n")) !== -1) {
        var event = parseEvent(buffer.slice(0, end));
        buffer = buffer.slice(end + 2);
        if (event && onEvent(event)) {
          reader.cancel().catch(function () {});
          return true;
        }
      }
    }
  }

  function fillTags(node, values, extra) {
    node.replaceChildren.apply(node, values.map(tag).concat(extra ? [el("span", { class: "muted", text: extra })] : []));
    if (!values.length && !extra) node.replaceChildren(el("span", { class: "muted", text: "—" }));
  }

  // Seconds the browser clock is ahead of the server's, so elapsed times survive clock skew.
  var clockSkew = 0;

  function elapsedText(seconds) {
    seconds = Math.max(0, Math.round(seconds));
    return seconds < 60 ? seconds + "s" : Math.floor(seconds / 60) + "m " + (seconds % 60) + "s";
  }

  function tickElapsed() {
    var now = Date.now() / 1000 - clockSkew;
    document.querySelectorAll("#progress-activity [data-started]").forEach(function (node) {
      node.textContent = elapsedText(now - Number(node.getAttribute("data-started")));
    });
  }

  function stepRow(item, trailing, cls) {
    return el("li", { class: cls || "" }, [
      el("span", { class: "mono step-host", text: item.address }),
      el("span", { class: "step-service", text: item.service }),
      item.detail ? el("span", { class: "muted mono", text: item.detail }) : null,
      trailing,
    ]);
  }

  function showActivity(p) {
    var running = p.status === "running";
    var list = $("progress-activity");
    var rows = p.activity.map(function (item) {
      var timer = el("span", { class: "muted mono step-time", text: "" });
      timer.setAttribute("data-started", String(item.started));
      return stepRow(item, timer);
    });
    if (!rows.length) {
      var idle = p.status === "pending" ? "Waiting to start…" : running ? "Between steps…" : "Nothing in progress";
      rows = [el("li", { class: "muted", text: idle })];
    }
    list.replaceChildren.apply(list, rows);
    var hidden = p.activity_count - p.activity.length;
    $("progress-activity-count").textContent =
      p.activity_count > 1 ? p.activity_count + " steps in parallel" + (hidden > 0 ? " (" + hidden + " not shown)" : "") : "";
    var recent = $("progress-recent");
    var done = p.recent.map(function (item) {
      var failed = item.outcome === "failed";
      var result = el("span", { class: failed ? "text-rose" : "muted mono", text: (failed ? "failed · " : "") + elapsedText(item.seconds) });
      return stepRow(item, result, failed ? "step-failed" : "");
    });
    recent.replaceChildren.apply(recent, done.length ? done : [el("li", { class: "muted", text: "—" })]);
    clockSkew = Date.now() / 1000 - (p.server_time || Date.now() / 1000);
    tickElapsed();
  }

  window.setInterval(tickElapsed, 1000);

  function showProgress(p) {
    var finished = p.hosts_reached;
    var bar = $("progress-bar");
    bar.max = Math.max(p.host_count, 1);
    bar.value = Math.min(finished, bar.max);
    var status = $("progress-status");
    status.textContent = p.status;
    status.className = "badge s-" + p.status;
    $("progress-scan").textContent = "#" + p.scan_id;
    $("progress-count").textContent = finished + " / " + p.host_count + " hosts";
    $("progress-phase").textContent = p.phase;
    $("progress-wave").textContent = String(p.wave);
    $("progress-reached").textContent = String(p.hosts_reached);
    $("progress-failed").textContent = String(p.hosts_failed);
    fillTags($("progress-methods"), p.methods_in_flight);
    var more = p.in_flight_count - p.in_flight.length;
    fillTags($("progress-inflight"), p.in_flight, more > 0 ? "+" + more + " more" : "");
    showActivity(p);
    if (p.status === "running" || p.status === "pending") setLive("live", "Live · scan #" + p.scan_id + " " + p.phase);
  }

  function addHost(host, seen) {
    if (seen[host.address]) return;
    seen[host.address] = true;
    $("progress-events").prepend(
      el("li", {}, [
        el("span", { class: "mono", text: host.address }),
        host.hostname ? el("span", { class: "muted", text: host.hostname }) : null,
        badge(host.tier_label, host.tier_class),
        host.requires_isolation ? badge("Isolate", "t-exposed") : null,
        host.error ? el("span", { class: "text-rose", text: host.error }) : null,
      ])
    );
  }

  function sleep(ms, signal) {
    return new Promise(function (resolve) {
      var timer = window.setTimeout(resolve, ms);
      signal.addEventListener("abort", function () {
        window.clearTimeout(timer);
        resolve();
      });
    });
  }

  async function watch(scanId) {
    if (state.watch) state.watch.abort();
    var controller = new AbortController();
    state.watch = controller;
    var seen = {};
    $("progress-card").hidden = false;
    $("progress-events").replaceChildren();
    setLive("live", "Connecting to scan #" + scanId + "…");

    function handle(event) {
      if (event.type === "progress") showProgress(event.data);
      else if (event.type === "host") addHost(event.data, seen);
      else if (event.type === "done") {
        var failed = event.data.status === "failed";
        toast("Scan #" + scanId + " " + event.data.status + (event.data.error ? ": " + event.data.error : ""), failed);
        setLive(failed ? "error" : "idle", "Scan #" + scanId + " " + event.data.status);
        loadScans().then(function () {
          if (state.current === scanId) selectScan(scanId, false);
        });
        return true;
      } else if (event.type === "error") {
        toast(event.data.detail || "Progress stream error", true);
        return true;
      }
      return false; /* timeout: reconnect below */
    }

    for (var attempt = 0; attempt <= MAX_RECONNECTS && !controller.signal.aborted; attempt += 1) {
      try {
        var response = await request("/scans/" + scanId + "/events", {
          headers: { Accept: "text/event-stream" },
          signal: controller.signal,
        });
        if (!response.body) throw new Error("Streaming is not supported by this browser");
        if (await readStream(response.body, handle)) return;
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError) {
          toast(err.message, true);
          setLive("error", "Stream unavailable");
          return;
        }
      }
      await sleep(Math.min(2000 * (attempt + 1), 10000), controller.signal);
    }
    if (!controller.signal.aborted) setLive("error", "Lost the progress stream");
  }

  /* -- New Scan and IPAM modals ---------------------------------------------------- */

  function splitList(value) {
    return value
      .split(/[\s,]+/)
      .map(function (item) {
        return item.trim();
      })
      .filter(Boolean);
  }

  function checkedMethods(form, name) {
    var methods = [];
    form.querySelectorAll('input[name="' + name + '"]:checked').forEach(function (input) {
      input.value.split(",").forEach(function (method) {
        if (methods.indexOf(method) === -1) methods.push(method);
      });
    });
    return methods;
  }

  function attested(form) {
    var box = form.querySelector('input[name="authorized"]');
    if (box && !box.checked) {
      box.focus();
      toast("Confirm that you are authorized to scan these targets with read-only credentials.", true);
      return false;
    }
    return true;
  }

  function setBusy(form, busy) {
    form.querySelectorAll("button").forEach(function (button) {
      button.disabled = busy;
    });
  }

  async function launched(scan) {
    toast("Scan #" + scan.scan_id + " accepted: " + scan.host_count + " hosts.");
    state.current = scan.scan_id;
    state.environment = null;
    state.manage = false;
    await loadScans();
    window.history.pushState({ scanId: scan.scan_id }, "", "/scans/" + scan.scan_id);
    $("scan-select").value = String(scan.scan_id);
    $("export-button").disabled = false;
    watch(scan.scan_id);
  }

  // -- device login (Authenticated SSH, NETCONF, RESTCONF) ---------------------------------

  var LOGIN_METHODS = ["ssh", "netconf", "restconf"];
  var LOGIN_FIELDS = ["login-user", "login-password", "login-key", "login-passphrase", "login-cert"];

  function updateLogin() {
    var form = $("manual-form");
    var needed = checkedMethods(form, "method").some(function (method) {
      return LOGIN_METHODS.indexOf(method) !== -1;
    });
    $("login-section").hidden = !needed;
    var mode = $("login-mode").value;
    $("login-fields").hidden = mode === "server";
    $("login-password-box").hidden = mode !== "password";
    $("login-key-box").hidden = mode !== "key";
  }

  var SNMP_FIELDS = ["snmp-community", "snmp-user", "snmp-auth-key", "snmp-priv-key"];

  function updateSnmp() {
    var needed = checkedMethods($("manual-form"), "method").indexOf("snmp") !== -1;
    $("snmp-section").hidden = !needed;
    var mode = $("snmp-mode").value;
    $("snmp-fields").hidden = mode === "server";
    $("snmp-v2c-box").hidden = mode !== "2c";
    $("snmp-v3-box").hidden = mode !== "3";
  }

  // The SNMP login typed into the dialog, null for the server's, or false if incomplete.
  function readSnmp() {
    var mode = $("snmp-mode").value;
    if ($("snmp-section").hidden || mode === "server") return null;
    var login = { version: mode };
    var missing = null;
    if (mode === "2c") {
      login.community = $("snmp-community").value;
      if (!login.community) missing = "snmp-community";
    } else {
      login.username = $("snmp-user").value.trim();
      login.auth_protocol = $("snmp-auth-protocol").value;
      login.auth_key = $("snmp-auth-key").value;
      login.priv_key = $("snmp-priv-key").value;
      missing = ["snmp-user", "snmp-auth-key", "snmp-priv-key"].find(function (id) {
        return !$(id).value.trim();
      });
    }
    if (missing) {
      $(missing).focus();
      toast("Enter the SNMP login: " + (mode === "2c" ? "the community string." : "username and both passphrases."), true);
      return false;
    }
    return login;
  }

  function clearLogin() {
    LOGIN_FIELDS.concat(SNMP_FIELDS, ["login-key-file", "login-cert-file"]).forEach(function (id) {
      $(id).value = "";
    });
    $("host-login-list").textContent = "";  // drops the rows and every secret typed into them
  }

  // -- logins for particular hosts or ranges ------------------------------------------------

  function addHostLogin() {
    var row = $("host-login-template").content.firstElementChild.cloneNode(true);
    $("host-login-list").appendChild(row);
    row.querySelector(".hl-target").focus();
  }

  function updateHostLogin(row) {
    var key = row.querySelector(".hl-mode").value === "key";
    row.querySelector(".hl-password-box").hidden = key;
    row.querySelector(".hl-key-box").hidden = !key;
  }

  // The per-host logins typed into the dialog ([] for none), or false if one is incomplete.
  function readHostLogins() {
    var logins = [];
    if ($("login-section").hidden) return logins;
    var rows = $("host-login-list").querySelectorAll(".host-login");
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var key = row.querySelector(".hl-mode").value === "key";
      var login = { username: row.querySelector(".hl-user").value.trim(), method: key ? "key" : "password" };
      var target = row.querySelector(".hl-target").value.trim();
      var missing = null;
      if (!target) missing = ".hl-target";
      else if (!login.username) missing = ".hl-user";
      if (key) {
        login.private_key = row.querySelector(".hl-key").value.trim();
        if (!missing && !login.private_key) missing = ".hl-key";
        var passphrase = row.querySelector(".hl-passphrase").value;
        if (passphrase) login.passphrase = passphrase;
      } else {
        login.password = row.querySelector(".hl-password").value;
        if (!missing && !login.password) missing = ".hl-password";
      }
      if (missing) {
        row.querySelector(missing).focus();
        toast("Complete each login for a specific host or range: the address or range, a username, and a password or private key.", true);
        return false;
      }
      logins.push({ target: target, login: login });
    }
    return logins;
  }

  // The login typed into the dialog, or null to use the server's credentials.
  // Returns false (after telling the user) when it is incomplete.
  function readLogin(form) {
    var mode = $("login-mode").value;
    if ($("login-section").hidden || mode === "server") return null;
    var username = $("login-user").value.trim();
    var login = { username: username, method: mode };
    var missing = null;
    if (!username) missing = "login-user";
    if (mode === "password") {
      login.password = $("login-password").value;
      if (!missing && !login.password) missing = "login-password";
    } else {
      login.private_key = $("login-key").value.trim();
      if (!missing && !login.private_key) missing = "login-key";
      if ($("login-passphrase").value) login.passphrase = $("login-passphrase").value;
      if ($("login-cert").value.trim()) login.certificate = $("login-cert").value.trim();
    }
    if (missing) {
      $(missing).focus();
      toast("Enter the device login: " + (mode === "password" ? "username and password." : "username and private key."), true);
      return false;
    }
    return login;
  }

  function loadFile(input) {
    var file = input.files && input.files[0];
    if (!file) return;
    if (file.size > 32768) {
      toast("That file is too large for a key or certificate.", true);
      input.value = "";
      return;
    }
    var fill = input.getAttribute("data-fill");
    var field = fill
      ? $(fill)
      : input.closest(".host-login").querySelector(input.getAttribute("data-fill-class"));
    var reader = new FileReader();
    reader.onload = function () {
      field.value = String(reader.result);
    };
    reader.readAsText(file);
  }

  async function submitManual(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var targets = splitList(form.elements.targets.value);
    if (!targets.length) {
      form.elements.targets.focus();
      toast("Enter at least one target.", true);
      return;
    }
    if (!attested(form)) return;
    var methods = checkedMethods(form, "method");
    var body = { targets: targets.map(pulledTarget(methods)), discovery_methods: methods.length ? methods : null };
    var login = readLogin(form);
    if (login === false) return;
    if (login) body.login = login;
    var hostLogins = readHostLogins();
    if (hostLogins === false) return;
    if (hostLogins.length) body.host_logins = hostLogins;
    var snmp = readSnmp();
    if (snmp === false) return;
    if (snmp) body.snmp = snmp;
    if (form.elements.eval_standard.value) body.eval_standard = form.elements.eval_standard.value;
    if (form.elements.lldp_max_depth.value !== "") body.lldp_max_depth = Number(form.elements.lldp_max_depth.value);
    var allowlist = splitList(form.elements.crawl_allowlist.value);
    if (allowlist.length) body.crawl_allowlist = allowlist;
    if (form.elements.environment_id.value) body.environment_id = Number(form.elements.environment_id.value);
    if (form.elements.description.value.trim()) body.description = form.elements.description.value.trim();
    setBusy(form, true);
    try {
      var scan = await postJson("/scan", body);
      clearLogin();
      form.elements.description.value = "";
      $("scan-dialog").close();
      await launched(scan);
    } catch (err) {
      toast(err.message || String(err), true);
    } finally {
      setBusy(form, false);
    }
  }

  async function rescan(button) {
    var address = button.getAttribute("data-rescan");
    var confirmed = window.confirm(
      "Re-scan " + address + "?\n\nOnly scan devices you are authorized to assess, with read-only credentials."
    );
    if (!confirmed) return;
    var methods = (button.getAttribute("data-methods") || "").split(",").filter(Boolean);
    var body = { targets: [address], discovery_methods: methods.length ? methods : null };
    var standard = button.getAttribute("data-standard");
    if (standard) body.eval_standard = standard;
    button.disabled = true;
    try {
      await launched(await postJson("/scan", body));
    } catch (err) {
      toast(err.message || String(err), true);
    } finally {
      button.disabled = false;
    }
  }

  /* -- Pull hosts from IPAM (New Scan) --------------------------------------------- */

  function kindLabel(kind) {
    return KIND_LABELS[kind] || kind;
  }

  function hostOf(url) {
    try {
      return new URL(url).host;
    } catch (err) {
      return url;
    }
  }

  // What launching needs to know about a pulled host: its vendor and DCIM metadata, and how
  // the IPAM's auto methods differ from the methods ticked when it was pulled ("redfish" only
  // for a BMC, or extras such as ikev2), so changing the ticked methods afterwards still works.
  function pulledSpec(target, base) {
    var methods = target.discovery_methods || [];
    var only =
      methods.length === 1 && methods[0] === "redfish" && !(base.length === 1 && base[0] === "redfish");
    return {
      vendor: target.vendor || null,
      inventory: target.inventory || null,
      only: only,
      extra: only
        ? []
        : methods.filter(function (method) {
            return base.indexOf(method) === -1;
          }),
    };
  }

  function pulledTarget(ticked) {
    var base = ticked.length ? ticked : ["ssh"];
    return function (address) {
      var pulled = state.pulled[address];
      if (!pulled) return address;
      var methods = pulled.only
        ? ["redfish"]
        : base.concat(
            pulled.extra.filter(function (method) {
              return base.indexOf(method) === -1;
            })
          );
      var spec = { target: address, discovery_methods: methods };
      if (pulled.vendor) spec.vendor = pulled.vendor;
      if (pulled.inventory) spec.inventory = pulled.inventory;
      return spec;
    };
  }

  function renderFilters() {
    $("ipam-filters").replaceChildren.apply(
      $("ipam-filters"),
      state.filters.map(function (filter, index) {
        var remove = el("button", { type: "button", "aria-label": "Remove " + filter.kind + " " + filter.value, text: "×" });
        remove.addEventListener("click", function () {
          state.filters.splice(index, 1);
          renderFilters();
        });
        return el("span", { class: "chip" }, [filter.kind + ": ", el("span", { class: "mono", text: filter.value }), " ", remove]);
      })
    );
  }

  function addFilter() {
    var kind = $("ipam-filter-kind").value;
    var input = $("ipam-filter-value");
    splitList(input.value.replace(/\s+/g, ",")).forEach(function (value) {
      var duplicate = state.filters.some(function (f) {
        return f.kind === kind && f.value === value;
      });
      if (!duplicate) state.filters.push({ kind: kind, value: value });
    });
    input.value = "";
    renderFilters();
  }

  function pullSummary(sync, added, listed) {
    var parts = [kindLabel(sync.source) + ": " + sync.device_count + " devices matched"];
    if (!sync.targets.length) return parts[0] + ", none with a usable address.";
    parts.push(added + " added");
    if (listed) parts.push(listed + " already listed");
    if (sync.skipped.length) parts.push(sync.skipped.length + " skipped (no usable address)");
    if (sync.truncated) parts.push("truncated: narrow the filters for the rest");
    return parts.join(", ") + ".";
  }

  async function pullHosts() {
    var form = $("manual-form");
    if ($("ipam-filter-value").value.trim()) addFilter();
    if (!state.filters.length) {
      $("ipam-filter-value").focus();
      toast("Add at least one filter (site, device role, tag, tenant or platform).", true);
      return;
    }
    var base = checkedMethods(form, "method").filter(function (method) {
      return method !== "lldp_crawl";
    });
    var body = {
      dry_run: true,
      auto_methods: form.elements.auto_methods.checked,
      prefer_oob: form.elements.prefer_oob.checked,
      include_oob_targets: form.elements.include_oob_targets.checked,
    };
    state.filters.forEach(function (filter) {
      (body[filter.kind] = body[filter.kind] || []).push(filter.value);
    });
    if (form.elements.ipam_source.value) body.source = form.elements.ipam_source.value;
    if (base.length) body.discovery_methods = base;
    var button = $("pull-hosts");
    button.disabled = true;
    $("pull-result").textContent = "Pulling…";
    try {
      var sync = await postJson("/scans/ipam-sync", body);
      var effective = base.length ? base : ["ssh"];
      var lines = splitList(form.elements.targets.value);
      var listed = 0;
      var added = 0;
      sync.targets.forEach(function (target) {
        state.pulled[target.address] = pulledSpec(target, effective);
        if (lines.indexOf(target.address) !== -1) listed += 1;
        else {
          lines.push(target.address);
          added += 1;
        }
      });
      form.elements.targets.value = lines.join("\n");
      $("pull-result").textContent = pullSummary(sync, added, listed);
    } catch (err) {
      $("pull-result").textContent = "";
      toast(err.message || String(err), true);
    } finally {
      button.disabled = false;
    }
  }

  /* -- Connect IPAM ------------------------------------------------------------------- */

  async function sendJson(method, path, body) {
    var response = await request(path, {
      method: method,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return response.json();
  }

  function updateIpamUi() {
    var connected = state.ipam.length > 0;
    var button = $("ipam-button");
    button.setAttribute("data-connected", String(connected));
    $("ipam-button-text").textContent = connected
      ? "IPAM: " + state.ipam.map(function (c) { return kindLabel(c.kind); }).join(", ")
      : "Connect IPAM";

    $("pull-off").hidden = connected;
    $("pull-on").hidden = !connected;
    var select = $("pull-source");
    var previous = select.value;
    select.replaceChildren.apply(
      select,
      state.ipam.map(function (c) {
        return el("option", { value: c.kind, text: kindLabel(c.kind) + " · " + hostOf(c.url) });
      })
    );
    if (state.ipam.some(function (c) { return c.kind === previous; })) select.value = previous;
    $("pull-source-label").hidden = state.ipam.length < 2;

    $("ipam-connected").replaceChildren.apply(
      $("ipam-connected"),
      state.ipam.map(function (c) {
        var row = el("div", { class: "ipam-conn" }, [
          el("span", { class: "dot", "aria-hidden": "true" }),
          el("strong", { text: kindLabel(c.kind) }),
          el("span", { class: "mono", text: c.url }),
          badge(c.origin === "session" ? "connected here" : "server environment", ""),
          el("span", { class: "spacer" }),
        ]);
        if (c.origin === "session") {
          var forget = el("button", { type: "button", class: "btn ghost", text: "Disconnect" });
          forget.addEventListener("click", function () {
            disconnectIpam(c.kind);
          });
          row.appendChild(forget);
        }
        return row;
      })
    );
  }

  async function loadIpam() {
    try {
      state.ipam = await (await request("/ipam")).json();
    } catch (err) {
      state.ipam = [];
    }
    updateIpamUi();
  }

  async function disconnectIpam(kind) {
    try {
      await request("/ipam/" + encodeURIComponent(kind), { method: "DELETE" });
      toast("Disconnected from " + kindLabel(kind) + ".");
    } catch (err) {
      toast(err.message || String(err), true);
    }
    await loadIpam();
  }

  async function submitConnect(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var url = form.elements.url.value.trim();
    var token = form.elements.token.value.trim();
    if (!url || !token) {
      (url ? form.elements.token : form.elements.url).focus();
      toast("Enter the IPAM address and an API token.", true);
      return;
    }
    setBusy(form, true);
    try {
      var connection = await sendJson("PUT", "/ipam/" + encodeURIComponent(form.elements.kind.value), {
        url: url,
        token: token,
        verify_tls: form.elements.verify_tls.checked,
        allow_http: form.elements.allow_http.checked,
      });
      form.elements.token.value = "";
      await loadIpam();
      toast(
        "Connected to " + kindLabel(connection.kind) + " at " + hostOf(connection.url) + ": " +
          connection.device_count + " devices."
      );
      $("ipam-dialog").close();
    } catch (err) {
      toast(err.message || String(err), true);
    } finally {
      setBusy(form, false);
    }
  }

  /* -- wiring ------------------------------------------------------------------------- */

  function scanIdFromPath() {
    var match = /^\/scans\/(\d+)\/?$/.exec(window.location.pathname);
    return match ? Number(match[1]) : null;
  }

  /* -- updates -------------------------------------------------------------------- */

  var UPDATE_STALE_MS = 24 * 60 * 60 * 1000;

  // The server builds these from the repository name; only ever link to github.com.
  function githubLink(node, url) {
    var ok = typeof url === "string" && url.indexOf("https://github.com/") === 0;
    if (ok) node.setAttribute("href", url);
    else node.removeAttribute("href");
    return ok;
  }

  function updateMessage(info) {
    if (info.mode === "off") return "Update checks are turned off on this server (NETPQC_UPDATE_CHECK=off).";
    if (info.applied_version) {
      return (
        "Updated to " + info.applied_version + ". Restart netpqc to run it: press Ctrl+C in its terminal, then " +
        "start it again with ./netpqc. A restart ends any scan in progress." +
        (info.dependencies_changed ? " The launcher installs the changed dependencies on that start." : "")
      );
    }
    if (info.error) return info.error;
    if (info.update_available) {
      if (info.can_apply) return "Version " + info.latest_version + " is available.";
      return (
        "Version " + info.latest_version + " is available, but it cannot be installed from here: " +
        (info.apply_blocked_reason || "unknown reason") + "."
      );
    }
    if (info.latest_version) return "This is the newest release (checked " + formatTime(info.checked_at) + ").";
    return "Not checked yet.";
  }

  function renderUpdate() {
    var info = state.update;
    if (!info) return;
    var pending = !!info.applied_version;
    var available = info.update_available && !pending;
    $("update-button").setAttribute("data-available", String(available || pending));
    // The Settings menu hides the Updates item, so it carries the dot too.
    $("settings-button").setAttribute("data-attention", String(available || pending));
    $("update-button-text").textContent = pending ? "Restart needed" : available ? "Update available" : "Updates";
    $("update-current").textContent = info.current_version;
    $("update-latest").textContent = info.latest_version || "not checked";
    $("update-message").textContent = updateMessage(info);
    var off = info.mode === "off";
    $("update-check").hidden = off;
    var apply = $("update-apply");
    apply.hidden = !info.can_apply;
    apply.removeAttribute("data-armed");
    $("update-apply-text").textContent = "Update to " + (info.latest_version || "");
    var links = $("update-links");
    var notes = githubLink($("update-notes"), info.update_available ? info.release_notes_url : null);
    var zip = githubLink($("update-download"), info.update_available && !info.can_apply ? info.download_url : null);
    $("update-notes").hidden = !notes;
    $("update-download").hidden = !zip;
    $("update-download-sep").hidden = !(notes && zip);
    links.hidden = !(notes || zip);
  }

  async function loadUpdate() {
    try {
      state.update = await (await request("/update")).json();
    } catch (err) {
      return; // the dialog stays on "Updates"; a missing key is asked for by the other requests
    }
    renderUpdate();
    var info = state.update;
    if (info.mode !== "auto" || info.applied_version) return;
    var checked = info.checked_at ? Date.parse(info.checked_at) : NaN;
    if (isNaN(checked) || Date.now() - checked > UPDATE_STALE_MS) checkUpdate(true);
  }

  async function checkUpdate(quiet) {
    var button = $("update-check");
    button.disabled = true;
    try {
      state.update = await (await request("/update/check", { method: "POST" })).json();
      renderUpdate();
      if (!quiet && state.update.error) toast(state.update.error, true);
    } catch (err) {
      if (!quiet) toast(err.message || String(err), true);
    } finally {
      button.disabled = false;
    }
  }

  // Two clicks: the first arms the button, so one stray click cannot replace the code.
  async function applyUpdate() {
    var info = state.update;
    var button = $("update-apply");
    if (!info || !info.can_apply) return;
    if (!button.hasAttribute("data-armed")) {
      button.setAttribute("data-armed", "");
      $("update-apply-text").textContent = "Click again to update to " + info.latest_version;
      return;
    }
    button.disabled = true;
    try {
      state.update = await (await request("/update/apply", { method: "POST" })).json();
      renderUpdate();
      toast("Updated to " + state.update.applied_version + ". Restart netpqc to run it.");
    } catch (err) {
      renderUpdate();
      $("update-message").textContent = err.message || String(err);
      toast(err.message || String(err), true);
    } finally {
      button.disabled = false;
    }
  }

  // Header menus: Export and Settings. Each button owns the list named by aria-controls.
  function closeMenus(except) {
    document.querySelectorAll(".menu > button[aria-controls]").forEach(function (button) {
      if (button === except) return;
      $(button.getAttribute("aria-controls")).hidden = true;
      button.setAttribute("aria-expanded", "false");
    });
  }

  function toggleMenu(button) {
    var list = $(button.getAttribute("aria-controls"));
    var open = list.hidden;
    closeMenus(button);
    list.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (open) list.querySelector("button").focus();
  }

  function init() {
    var keyDialog = $("key-dialog");
    keyDialog.addEventListener("close", function () {
      var action = keyDialog.returnValue;
      if (action === "save") storeKey($("key-input").value.trim());
      else if (action === "clear") storeKey("");
      $("key-input").value = "";
      var saved = action === "save" && !!state.key;
      state.keyWaiters.splice(0).forEach(function (resolve) {
        resolve(saved);
      });
    });
    $("api-key-button").addEventListener("click", function () {
      askForKey("Enter the X-API-Key for this server.").then(function (saved) {
        if (saved) loadScans().then(loadIpam).then(loadUpdate);
      });
    });

    $("new-scan").addEventListener("click", function () {
      fillEnvironmentChoice();
      $("scan-dialog").showModal();
    });
    $("environments-button").addEventListener("click", openEnvironments);
    $("env-list").addEventListener("click", function (event) {
      var open = event.target.closest("[data-env-open]");
      var manage = event.target.closest("[data-env-manage-open]");
      if (!open && !manage) return;
      $("env-dialog").close();
      if (open) selectEnvironment(Number(open.getAttribute("data-env-open")));
      else showManage(Number(manage.getAttribute("data-env-manage-open")));
    });
    $("env-form").addEventListener("submit", submitEnvironment);
    $("ipam-button").addEventListener("click", function () {
      $("ipam-dialog").showModal();
    });
    $("update-button").addEventListener("click", function () {
      renderUpdate();
      $("update-dialog").showModal();
    });
    $("update-check").addEventListener("click", function () {
      checkUpdate(false);
    });
    $("update-apply").addEventListener("click", applyUpdate);
    $("update-dialog").addEventListener("close", renderUpdate);
    $("pull-connect").addEventListener("click", function () {
      $("ipam-dialog").showModal();
    });
    document.querySelectorAll("dialog [data-close]").forEach(function (button) {
      button.addEventListener("click", function () {
        button.closest("dialog").close();
      });
    });

    $("report-slot").addEventListener("click", function (event) {
      var button = event.target.closest("[data-rescan]");
      if (button) rescan(button);
      var environmentButton = event.target.closest(
        "[data-env-remove],[data-env-add],[data-env-delete],[data-env-manage],[data-env-back],[data-scan-describe]"
      );
      if (environmentButton) environmentAction(environmentButton);
    });
    $("report-slot").addEventListener("submit", function (event) {
      var form = event.target.closest("form[data-env-edit]");
      if (!form) return;
      event.preventDefault();
      saveEnvironment(form);
    });
    $("report-slot").addEventListener("input", function (event) {
      if (event.target.hasAttribute("data-env-filter")) applyFilter(event.target);
    });
    $("report-slot").addEventListener("keydown", function (event) {
      if (event.key !== "Enter" || !event.target.hasAttribute("data-scan-desc")) return;
      event.preventDefault();
      var button = $("report-slot").querySelector('[data-scan-describe="' + event.target.getAttribute("data-scan-desc") + '"]');
      if (button) environmentAction(button);
    });
    $("manual-form").addEventListener("submit", submitManual);
    $("manual-form").addEventListener("change", function (event) {
      if (event.target.name === "method" || event.target.id === "login-mode") updateLogin();
      if (event.target.name === "method" || event.target.id === "snmp-mode") updateSnmp();
    });
    $("scan-dialog").addEventListener("close", clearLogin);
    $("host-login-add").addEventListener("click", addHostLogin);
    $("host-login-list").addEventListener("change", function (event) {
      var row = event.target.closest(".host-login");
      if (!row) return;
      if (event.target.classList.contains("hl-mode")) updateHostLogin(row);
      if (event.target.classList.contains("hl-key-file")) loadFile(event.target);
    });
    $("host-login-list").addEventListener("click", function (event) {
      var remove = event.target.closest(".hl-remove");
      if (remove) remove.closest(".host-login").remove();
    });
    document.querySelectorAll("[data-fill]").forEach(function (input) {
      input.addEventListener("change", function () {
        loadFile(input);
      });
    });
    updateLogin();
    updateSnmp();
    var ipamForm = $("ipam-form");
    ipamForm.addEventListener("submit", submitConnect);
    $("ipam-dialog").addEventListener("close", function () {
      ipamForm.elements.token.value = "";
    });
    $("pull-hosts").addEventListener("click", pullHosts);
    $("ipam-filter-add").addEventListener("click", addFilter);
    $("ipam-filter-value").addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        addFilter();
      }
    });

    document.querySelectorAll(".menu > button[aria-controls]").forEach(function (button) {
      button.addEventListener("click", function () {
        toggleMenu(button);
      });
    });
    $("export-list").addEventListener("click", function (event) {
      var item = event.target.closest("[data-export]");
      if (!item) return;
      closeMenus();
      download(item.getAttribute("data-export"));
    });
    // An item of Settings opens its dialog (handlers above); the menu closes behind it.
    $("settings-list").addEventListener("click", function () {
      closeMenus();
    });
    document.addEventListener("click", function (event) {
      if (!event.target.closest(".menu")) closeMenus();
    });
    document.addEventListener("keydown", function (event) {
      if (event.key !== "Escape") return;
      var open = document.querySelector(".menu > button[aria-expanded='true']");
      if (!open) return;
      closeMenus();
      open.focus();
    });

    $("scan-select").addEventListener("change", function (event) {
      var value = event.target.value;
      if (value.indexOf("env:") === 0) {
        selectEnvironment(Number(value.slice(4)));
        return;
      }
      var id = Number(value);
      if (id) selectScan(id, true);
    });
    window.addEventListener("popstate", function () {
      var id = scanIdFromPath();
      if (id) selectScan(id, false);
    });

    var initial = Number(document.body.getAttribute("data-scan-id")) || scanIdFromPath();
    state.current = initial;
    loadScans().then(function (scans) {
      var id = initial || (scans.length ? scans[0].id : null);
      if (id) selectScan(id, false);
    }).then(loadIpam).then(loadUpdate);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
