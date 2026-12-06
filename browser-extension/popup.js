// The popup talks to the local agent (publiclocal agent) with the token
// saved in the extension's settings. Everything it shows comes from the
// agent; it never touches the page in the tab beyond reading its URL.
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var api = { url: "http://127.0.0.1:4041", token: "" };

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  function call(method, path, body) {
    return fetch(api.url + path, {
      method: method,
      headers: { Authorization: "Bearer " + api.token, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    }).then(function (r) {
      if (r.status === 204) return null;
      return r.text().then(function (t) {
        if (!r.ok) throw new Error(t.trim() || r.status);
        return t ? JSON.parse(t) : null;
      });
    });
  }

  function showSetup(msg) {
    $("setup").hidden = false; $("share").hidden = true; $("list").hidden = true;
    $("setupmsg").textContent = msg;
  }

  function currentTab() {
    return new Promise(function (res) {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) { res(tabs && tabs[0]); });
    });
  }

  function localPort(url) {
    try {
      var u = new URL(url);
      if (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]" || u.hostname.endsWith(".localhost")) {
        return u.port || (u.protocol === "https:" ? "443" : "80");
      }
    } catch (e) {}
    return "";
  }

  function renderList(tunnels) {
    var list = $("list");
    list.replaceChildren();
    if (!tunnels.length) { list.hidden = true; return; }
    list.hidden = false;
    tunnels.forEach(function (t) {
      var row = el("div", "tunnel");
      var link = el("span", "link", t.url.replace(/^https?:\/\//, "") + "  ← " + t.local.replace("127.0.0.1:", ":"));
      var copy = el("button", "quiet", "Copy");
      copy.onclick = function () { navigator.clipboard.writeText(t.url).then(function () { copy.textContent = "Copied"; }); };
      var open = el("button", "quiet", "Open");
      open.onclick = function () { chrome.tabs.create({ url: t.url }); };
      var stop = el("button", "quiet", "Stop");
      stop.onclick = function () { call("DELETE", "/api/tunnels/" + t.id).then(refresh); };
      row.append(link, copy, open, stop);
      list.append(row);
    });
  }

  function refresh() {
    return call("GET", "/api/tunnels").then(renderList);
  }

  function init() {
    chrome.storage.local.get(["agentUrl", "token"], function (s) {
      if (s.agentUrl) api.url = s.agentUrl;
      api.token = s.token || "";
      if (!api.token) return showSetup("Paste the token shown by `publiclocal agent` into Settings.");
      call("GET", "/api/status").then(function () {
        $("setup").hidden = true; $("share").hidden = false;
        return currentTab();
      }).then(function (tab) {
        var port = tab ? localPort(tab.url) : "";
        if (port) { $("port").value = port; $("tabinfo").textContent = "This tab is on localhost:" + port; }
        else { $("tabinfo").textContent = "Not a localhost tab; type a port."; }
        return refresh();
      }).catch(function (e) {
        showSetup(/401/.test(e.message) || /token/.test(e.message) ? "The agent refused the token. Check Settings." : "Cannot reach the agent. Run `publiclocal agent` in a terminal and keep it open.");
      });
    });
  }

  $("who").onchange = function () { $("pwrow").hidden = $("who").value !== "password"; };
  $("opensettings").onclick = function () { chrome.runtime.openOptionsPage(); };
  $("retry").onclick = init;
  $("go").onclick = function () {
    var port = parseInt($("port").value, 10);
    if (!port) { $("msg").textContent = "Which port?"; return; }
    var body = { port: port, expires: $("expires").value };
    if ($("who").value === "password") {
      if (!$("pw").value) { $("msg").textContent = "Enter a password."; return; }
      body.password = $("pw").value;
    }
    $("go").disabled = true; $("msg").textContent = "Opening the link…";
    call("POST", "/api/tunnels", body).then(function (t) {
      $("msg").textContent = ""; $("go").disabled = false;
      navigator.clipboard.writeText(t.url).catch(function () {});
      $("msg").className = "ok"; $("msg").textContent = "Shared, link copied.";
      return refresh();
    }).catch(function (e) { $("go").disabled = false; $("msg").className = "err"; $("msg").textContent = e.message; });
  };
  init();
})();
