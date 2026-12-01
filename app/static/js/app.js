/* NEXSHIELD — Application Shell, Health Polling, Filters & Safe DOM Helpers */

(function () {
  "use strict";

  // 1. Mobile Navigation Drawer
  var toggle = document.querySelector("[data-nav-toggle]");
  var rail = document.querySelector("[data-nav-rail]");

  function setDrawerState(open) {
    if (!toggle || !rail) return;
    rail.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (toggle && rail) {
    toggle.addEventListener("click", function () {
      setDrawerState(!rail.classList.contains("is-open"));
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && rail.classList.contains("is-open")) {
        setDrawerState(false);
        toggle.focus();
      }
    });
  }

  // 2. Real Backend Health Check
  var healthDot = document.querySelector("[data-health-dot]");
  var healthLabel = document.querySelector("[data-health-label]");
  if (healthDot && healthLabel) {
    fetch("/health", { headers: { Accept: "application/json" } })
      .then(function (res) {
        if (!res.ok) throw new Error("Health check failed");
        return res.json();
      })
      .then(function (data) {
        if (data && data.status === "ok") {
          healthDot.classList.add("nex-status-dot--ok");
          healthLabel.textContent = "ENGINE ONLINE // v" + (data.version || "0.3");
        } else {
          healthDot.classList.add("nex-status-dot--error");
          healthLabel.textContent = "ENGINE DEGRADED";
        }
      })
      .catch(function () {
        healthDot.classList.add("nex-status-dot--error");
        healthLabel.textContent = "ENGINE UNREACHABLE";
      });
  }

  // 3. Shared Analyze Button Handler (used on Live Scan, Archive, Exposures, Reports)
  document.addEventListener("click", async function (event) {
    var btn = event.target.closest("[data-analyze-scan]");
    if (btn) {
      var scanId = btn.getAttribute("data-analyze-scan");
      if (!scanId) return;

      btn.disabled = true;
      var originalText = btn.textContent;
      btn.textContent = "Analyzing...";

      try {
        var res = await fetch("/assessments/api/scans/" + encodeURIComponent(scanId) + "/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({})
        });
        var data = await res.json();
        if (!res.ok) {
          btn.textContent = data.message || "Analysis failed";
          btn.disabled = false;
          return;
        }
        window.location.assign("/assessments/exposures?scan_id=" + encodeURIComponent(scanId));
      } catch (err) {
        btn.textContent = "Network error";
        btn.disabled = false;
        setTimeout(function () {
          btn.textContent = originalText;
        }, 2500);
      }
      return;
    }

    if (event.target.closest("[data-print-report]")) {
      window.print();
    }
  });

  // 4. Reports Scan Selector
  var reportSelect = document.querySelector("[data-report-select]");
  if (reportSelect) {
    reportSelect.addEventListener("change", function () {
      if (reportSelect.value) {
        window.location.assign("/reports/?scan_id=" + encodeURIComponent(reportSelect.value));
      }
    });
  }

  // 5. New Assessment Form Handler
  var scanForm = document.getElementById("nex-scan-form");
  if (scanForm) {
    var validateBtn = document.getElementById("nex-validate-btn");
    var submitBtn = document.getElementById("nex-scan-submit");
    var feedback = document.getElementById("nex-scan-feedback");
    var targetInput = document.getElementById("scan-target");
    var portsInput = document.getElementById("scan-ports");
    var confirmBox = document.getElementById("scan-auth-confirm");
    var validateUrl = scanForm.getAttribute("data-validate-url") || "/assessments/api/validate-target";
    var scanUrl = scanForm.getAttribute("data-scan-url") || "/assessments/api/scans";

    function showScanMessage(kind, text, actions) {
      if (!feedback) return;
      feedback.textContent = "";
      var box = document.createElement("div");
      box.className = "nex-alert " + (kind === "error" ? "nex-alert--error" : "nex-alert--info");
      var msg = document.createElement("div");
      msg.textContent = text;
      box.appendChild(msg);

      if (actions && actions.length) {
        var group = document.createElement("div");
        group.className = "nex-btn-group";
        group.style.marginTop = "var(--space-3)";
        actions.forEach(function (act) {
          var a = document.createElement("a");
          a.className = "nex-btn nex-btn--sm " + (act.primary ? "nex-btn--primary" : "nex-btn--secondary");
          a.href = act.href;
          a.textContent = act.label;
          group.appendChild(a);
        });
        box.appendChild(group);
      }
      feedback.appendChild(box);
    }

    if (validateBtn && targetInput) {
      validateBtn.addEventListener("click", async function () {
        var target = targetInput.value.trim();
        validateBtn.disabled = true;
        showScanMessage("info", "Validating target against authorization policy...");
        try {
          var res = await fetch(validateUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target: target })
          });
          var data = await res.json();
          if (!res.ok) {
            showScanMessage("error", (data.error_code || "INVALID") + ": " + (data.message || "Target rejected."));
            return;
          }
          showScanMessage(
            "info",
            "Target validated: " + data.normalized_target + " -> [" + (data.resolved_addresses || []).join(", ") + "]"
          );
        } catch (err) {
          showScanMessage("error", "Network error while contacting target validation API.");
        } finally {
          validateBtn.disabled = false;
        }
      });
    }

    scanForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (confirmBox && !confirmBox.checked) {
        showScanMessage("error", "AUTHORIZATION REQUIRED: Confirm target authorization before scanning.");
        confirmBox.focus();
        return;
      }

      var target = targetInput ? targetInput.value.trim() : "";
      var portsVal = portsInput ? portsInput.value.trim() : "";
      var payload = { target: target };
      if (portsVal) payload.ports = portsVal;

      if (submitBtn) submitBtn.disabled = true;
      if (validateBtn) validateBtn.disabled = true;
      showScanMessage("info", "Executing bounded synchronous TCP scan. Please wait...");

      try {
        var res = await fetch(scanUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        var data = await res.json();
        if (!res.ok) {
          showScanMessage("error", (data.error_code || "SCAN_ERROR") + ": " + (data.message || "Scan rejected."));
          return;
        }

        var scan = data.scan;
        showScanMessage(
          "info",
          "Scan " + scan.scan_id + " (" + scan.status.toUpperCase() + ") — Scanned " +
            scan.scanned_address + " | Open: " + scan.open_count + " / Checked: " + scan.total_ports_checked,
          [
            { label: "View Scan Results", href: "/assessments/live?scan_id=" + encodeURIComponent(scan.scan_id), primary: true },
            { label: "Port Intelligence", href: "/assessments/ports?scan_id=" + encodeURIComponent(scan.scan_id), primary: false }
          ]
        );
      } catch (err) {
        showScanMessage("error", "Network error while executing scan.");
      } finally {
        if (submitBtn) submitBtn.disabled = false;
        if (validateBtn) validateBtn.disabled = false;
      }
    });
  }

  // 6. Port Intelligence Filters
  var portSearch = document.getElementById("port-search");
  var portState = document.getElementById("port-state-filter");
  var portService = document.getElementById("port-service-filter");
  var portTable = document.getElementById("nex-ports-table");
  if (portSearch && portState && portService && portTable) {
    var applyPortFilters = function () {
      var q = portSearch.value.trim().toLowerCase();
      var st = portState.value;
      var sv = portService.value;
      portTable.querySelectorAll("tbody tr").forEach(function (tr) {
        var okSt = st === "all" || tr.getAttribute("data-state") === st;
        var okSv = sv === "all" || tr.getAttribute("data-service") === sv;
        var okQ = !q || (tr.getAttribute("data-search") || "").toLowerCase().indexOf(q) !== -1;
        tr.style.display = okSt && okSv && okQ ? "" : "none";
      });
    };
    portSearch.addEventListener("input", applyPortFilters);
    portState.addEventListener("change", applyPortFilters);
    portService.addEventListener("change", applyPortFilters);
  }

  // 7. Exposure Registry Filters
  var expSearch = document.getElementById("exp-search");
  var expSev = document.getElementById("exp-severity");
  var expVer = document.getElementById("exp-status");
  var expList = document.getElementById("nex-findings-list");
  if (expSearch && expSev && expVer && expList) {
    var applyExpFilters = function () {
      var q = expSearch.value.trim().toLowerCase();
      var s = expSev.value;
      var v = expVer.value;
      expList.querySelectorAll(".nex-finding-item").forEach(function (item) {
        var okS = s === "all" || item.getAttribute("data-severity") === s;
        var okV = v === "all" || item.getAttribute("data-verification") === v;
        var okQ = !q || (item.getAttribute("data-search") || "").toLowerCase().indexOf(q) !== -1;
        item.style.display = okS && okV && okQ ? "" : "none";
      });
    };
    expSearch.addEventListener("input", applyExpFilters);
    expSev.addEventListener("change", applyExpFilters);
    expVer.addEventListener("change", applyExpFilters);
  }

  // 8. Assessment Archive Filters
  var archSearch = document.getElementById("arch-search");
  var archStatus = document.getElementById("arch-status");
  var archTable = document.getElementById("nex-archive-table");
  if (archSearch && archStatus && archTable) {
    var applyArchFilters = function () {
      var q = archSearch.value.trim().toLowerCase();
      var st = archStatus.value;
      archTable.querySelectorAll("tbody tr").forEach(function (tr) {
        var okSt = st === "all" || tr.getAttribute("data-status") === st;
        var okQ = !q || (tr.getAttribute("data-search") || "").toLowerCase().indexOf(q) !== -1;
        tr.style.display = okSt && okQ ? "" : "none";
      });
    };
    archSearch.addEventListener("input", applyArchFilters);
    archStatus.addEventListener("change", applyArchFilters);
  }
})();
