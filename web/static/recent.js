// QuantumSSL: the visitor's own recent scans, kept only in this browser (plan §13, public mode).
// The page is built with createElement and textContent only; nothing is sent to the server.
(function () {
  "use strict";
  var KEY = "quantumssl.recent.v1";
  var MAX = 20;
  var ID = /^[a-z2-7]{26}$/;

  function load() {
    try {
      var v = JSON.parse(window.localStorage.getItem(KEY) || "[]");
      return Array.isArray(v) ? v : [];
    } catch (e) {
      return [];
    }
  }

  function save(list) {
    try {
      window.localStorage.setItem(KEY, JSON.stringify(list.slice(0, MAX)));
    } catch (e) {
      // storage full or disabled: nothing to keep
    }
  }

  // record keeps the result page's scan (its data-* attributes) at the top of the list.
  function record() {
    var el = document.getElementById("scan-record");
    if (!el) {
      return;
    }
    var d = el.dataset;
    if (!ID.test(d.id || "")) {
      return;
    }
    var list = load().filter(function (x) {
      return x && x.id !== d.id;
    });
    list.unshift({
      id: d.id,
      host: String(d.host || "").slice(0, 253),
      port: String(d.port || "").slice(0, 5),
      profile: String(d.profile || "").slice(0, 8),
      grade: String(d.grade || "").slice(0, 3),
      time: String(d.time || "").slice(0, 30)
    });
    save(list);
  }

  // GRADE_CLASS maps a grade to its class (the brand colour table in app.css); anything else is
  // shown as not graded. Classes come only from this map, never from storage.
  var GRADE_CLASS = { "A+": "grade-Aplus", "A": "grade-A", "A-": "grade-Aminus", "B": "grade-B", "C": "grade-C",
    "D": "grade-D", "E": "grade-E", "F": "grade-F", "T": "grade-T", "M": "grade-M" };
  var PROFILE = { nist: "NIST", cnsa2: "CNSA 2.0" };
  var MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December"];

  // when is a stored RFC 3339 time as "6 December 2026, 14:02 UTC", or "" if it is not one.
  function when(s) {
    var d = new Date(String(s || ""));
    if (isNaN(d.getTime())) {
      return "";
    }
    var hh = String(d.getUTCHours()).padStart(2, "0");
    var mm = String(d.getUTCMinutes()).padStart(2, "0");
    return d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() + ", " + hh + ":" + mm + " UTC";
  }

  // show builds the home page list (plan 3c §5.1): grade chip, target, profile and time.
  function show() {
    var box = document.getElementById("recent");
    if (!box) {
      return;
    }
    while (box.firstChild) {
      box.removeChild(box.firstChild);
    }
    var list = load().filter(function (x) {
      return x && typeof x.id === "string" && ID.test(x.id);
    });
    if (list.length === 0) {
      var p = document.createElement("p");
      p.textContent = box.dataset.empty || "";
      box.appendChild(p);
      return;
    }
    var ul = document.createElement("ul");
    ul.className = "rows recent-list";
    list.forEach(function (x) {
      var li = document.createElement("li");
      var grade = Object.prototype.hasOwnProperty.call(GRADE_CLASS, x.grade) ? x.grade : "";
      var chip = document.createElement("span");
      chip.className = "chip chip-grade " + (grade ? GRADE_CLASS[grade] : "grade-none");
      chip.textContent = grade || "none";
      li.appendChild(chip);
      var a = document.createElement("a");
      a.className = "mono recent-target";
      a.setAttribute("href", "/scans/" + x.id);
      a.textContent = String(x.host) + (x.port && x.port !== "0" ? ":" + String(x.port) : "");
      li.appendChild(a);
      var meta = document.createElement("span");
      meta.className = "meta";
      var parts = [];
      if (Object.prototype.hasOwnProperty.call(PROFILE, x.profile)) {
        parts.push(PROFILE[x.profile]);
      }
      if (when(x.time)) {
        parts.push(when(x.time));
      }
      meta.textContent = parts.join(", ");
      li.appendChild(meta);
      ul.appendChild(li);
    });
    box.appendChild(ul);
    var clear = document.createElement("button");
    clear.type = "button";
    clear.className = "btn";
    clear.textContent = "Clear this list";
    clear.addEventListener("click", function () {
      try {
        window.localStorage.removeItem(KEY);
      } catch (e) {
        // nothing to clear
      }
      show();
    });
    box.appendChild(clear);
  }

  record();
  show();
})();
