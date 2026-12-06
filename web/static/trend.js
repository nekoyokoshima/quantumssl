// QuantumSSL: the per-target trend chart (plan 3b §9.3, plan 3c §8). The data is the table#trend on
// the page, which stays the accessible and no-JavaScript version; this script reads it and draws a
// Chart.js line chart, one series per profile, with the grade letter in the tooltip. Colours come
// from the page's custom properties (brand/tokens.json), never from this file: the line is
// petrol (NIST solid, CNSA 2.0 dashed) and only the markers take their grade's colour. It uses
// createElement, setAttribute and textContent only, and sends nothing anywhere.
(function () {
  "use strict";
  var GRADE = /^(A\+|A-|[A-FTM])$/;
  // GRADE_TOKEN is the brand colour table (app.css .grade-*; report.GradeToken).
  var GRADE_TOKEN = { "A+": "--grade-a", "A": "--grade-a", "A-": "--grade-b", "B": "--grade-b", "C": "--grade-c",
    "D": "--grade-c", "E": "--grade-f", "F": "--grade-f", "T": "--grade-t", "M": "--grade-t" };

  function token(name) {
    return window.getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  var MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December"];

  // when labels a point with its date and time on two lines ("6 December 2026", "14:00 UTC"), so
  // scans on the same day keep their own labels (owner's final review).
  function when(s) {
    var d = new Date(String(s || ""));
    if (isNaN(d.getTime())) {
      return ["", ""];
    }
    return [d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear(),
      String(d.getUTCHours()).padStart(2, "0") + ":" + String(d.getUTCMinutes()).padStart(2, "0") + " UTC"];
  }

  function number(s) {
    var n = Number(s);
    return isFinite(n) && n >= 0 && n <= 100 ? n : null;
  }

  function draw() {
    var table = document.getElementById("trend");
    var box = document.getElementById("trend-chart");
    if (!table || !box || typeof window.Chart !== "function") {
      return;
    }
    var rows = table.querySelectorAll("tbody tr");
    var labels = [];
    var series = {};
    var order = [];
    rows.forEach(function (tr, i) {
      var d = tr.dataset;
      labels.push(when(d.time));
      var profile = String(d.series || "").slice(0, 16);
      if (!series[profile]) {
        series[profile] = { data: [], grades: [] };
        order.push(profile);
      }
      Object.keys(series).forEach(function (p) {
        series[p].data[i] = null;
        series[p].grades[i] = "";
      });
      series[profile].data[i] = number(d.score);
      series[profile].grades[i] = GRADE.test(d.grade || "") ? d.grade : "";
    });
    order.forEach(function (p) {
      for (var i = 0; i < labels.length; i++) {
        if (series[p].data[i] === undefined) {
          series[p].data[i] = null;
          series[p].grades[i] = "";
        }
      }
    });
    if (labels.length === 0) {
      return;
    }
    var petrol = token("--petrol");
    var muted = token("--ink-muted");
    var line = token("--line");
    var surface = token("--surface");
    var font = { family: token("--font-sans"), size: 13 };
    var canvas = document.createElement("canvas");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", String(box.dataset.label || "Score over time").slice(0, 300));
    canvas.textContent = "The table below has the same data.";
    box.appendChild(canvas);
    new window.Chart(canvas, {
      type: "line",
      data: {
        labels: labels,
        datasets: order.map(function (p) {
          return {
            label: p,
            data: series[p].data,
            spanGaps: true,
            borderColor: petrol,
            backgroundColor: surface,
            borderWidth: 2,
            borderDash: p === "CNSA 2.0" ? [6, 4] : [],
            pointRadius: 4,
            pointHoverRadius: 5,
            pointBorderWidth: 1,
            pointBorderColor: surface,
            pointBackgroundColor: series[p].grades.map(function (g) {
              return GRADE_TOKEN[g] ? token(GRADE_TOKEN[g]) : petrol;
            })
          };
        })
      },
      options: {
        animation: false,
        responsive: true,
        aspectRatio: 2.5,
        color: muted,
        font: font,
        scales: {
          x: { type: "category", title: { display: true, text: "Finished", color: muted, font: font },
            ticks: { color: muted, font: font }, grid: { color: line } },
          y: { min: 0, max: 100, title: { display: true, text: "Score", color: muted, font: font },
            ticks: { color: muted, font: font }, grid: { color: line } }
        },
        plugins: {
          legend: { labels: { color: muted, font: font, usePointStyle: false } },
          tooltip: {
            callbacks: {
              title: function (items) {
                return items.length ? labels[items[0].dataIndex].join(", ") : "";
              },
              label: function (ctx) {
                var g = series[ctx.dataset.label].grades[ctx.dataIndex];
                return ctx.dataset.label + ": " + ctx.parsed.y + (g ? " (grade " + g + ")" : "");
              }
            }
          }
        }
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", draw);
  } else {
    draw();
  }
})();
