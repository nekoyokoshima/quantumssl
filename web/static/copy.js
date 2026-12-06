// QuantumSSL: "Copy link" beside a result's actions (plan 3c §3.4, G53). It copies the result's
// permalink with the clipboard API. Without JavaScript or the clipboard API no button appears and
// the permalink stays a visible link. createElement, setAttribute and textContent only; nothing
// is sent anywhere.
(function () {
  "use strict";
  var PERMALINK = /^\/scans\/[a-z2-7]{26}$/;

  function init() {
    var link = document.getElementById("permalink");
    var box = document.getElementById("result-actions");
    if (!link || !box || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      return;
    }
    var href = link.getAttribute("href") || "";
    if (!PERMALINK.test(href)) {
      return;
    }
    var url = window.location.origin + href;
    var button = document.createElement("button");
    button.type = "button";
    button.className = "btn";
    button.textContent = "Copy link";
    var said = document.createElement("span");
    said.className = "meta";
    said.setAttribute("role", "status");
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(url).then(function () {
        said.textContent = "Link copied";
      }, function () {
        said.textContent = "The link could not be copied; use the permalink.";
      });
    });
    box.appendChild(button);
    box.appendChild(said);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
