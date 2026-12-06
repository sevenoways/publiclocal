(function () {
  var token = document.getElementById("token"), url = document.getElementById("url"), msg = document.getElementById("msg");
  chrome.storage.local.get(["agentUrl", "token"], function (s) {
    token.value = s.token || "";
    url.value = s.agentUrl || "http://127.0.0.1:4041";
  });
  document.getElementById("save").onclick = function () {
    var u = url.value.trim().replace(/\/+$/, "") || "http://127.0.0.1:4041";
    if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(u)) { msg.textContent = "The address must be http://127.0.0.1:PORT or http://localhost:PORT."; return; }
    chrome.storage.local.set({ token: token.value.trim(), agentUrl: u }, function () { msg.textContent = "Saved."; });
  };
})();
