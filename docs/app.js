(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const WEAK_PASSWORDS = new Set(["password", "changeme", "redis", "valkey", "admin", "123456", "12345678", "secret", "test"]);

  const SAMPLE_VULNERABLE = [
    "# Vulnerable Valkey / Redis configuration",
    "bind 0.0.0.0",
    "protected-mode no",
    "port 6379",
    "user default on nopass ~* +@all",
    "maxmemory 0",
    "maxmemory-policy noeviction"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "# Hardened Valkey / Redis production cache configuration",
    "bind 127.0.0.1 10.0.1.15",
    "protected-mode yes",
    "port 0",
    "tls-port 6379",
    "tls-cert-file /etc/valkey/tls/valkey.crt",
    "tls-key-file /etc/valkey/tls/valkey.key",
    "tls-ca-cert-file /etc/valkey/tls/ca.crt",
    "",
    "maxmemory 4gb",
    "maxmemory-policy allkeys-lru",
    "",
    "user default off",
    "user cache_app on >9fA8k2LmQp7xR4vZ1wN6bT3cY ~cache:* +@all -@dangerous -@scripting"
  ].join("\n");

  function parseDirectives(conf) {
    const out = [];
    String(conf || "").split(/\r?\n/).forEach(function (raw) {
      const line = raw.split("#")[0].trim();
      if (!line) return;
      const matches = line.match(/"[^"]*"|'[^']*'|\S+/g);
      if (matches && matches.length > 0) {
        out.push(matches.map(function (t) { return t.replace(/^['"]|['"]$/g, ""); }));
      }
    });
    return out;
  }

  function auditConf(conf) {
    const rows = parseDirectives(conf);
    const findings = [];

    const bindVals = [];
    let protectedMode = "yes";
    let requirepass = "";
    let aclfile = "";
    const users = [];
    const renamedCmds = {};
    let maxmemory = "";
    let maxmemoryPolicy = "";
    let port = "6379";
    let tlsPort = "";

    rows.forEach(function (row) {
      const key = row[0].toLowerCase();
      const args = row.slice(1);
      if (key === "bind") {
        args.forEach(function (a) { bindVals.push(a); });
      } else if (key === "protected-mode" && args[0]) {
        protectedMode = args[0].toLowerCase();
      } else if (key === "requirepass" && args[0]) {
        requirepass = args[0];
      } else if (key === "aclfile" && args[0]) {
        aclfile = args[0];
      } else if (key === "user" && args.length > 0) {
        users.push(args);
      } else if (key === "rename-command" && args.length >= 2) {
        renamedCmds[args[0].toUpperCase()] = args[1];
      } else if (key === "maxmemory" && args[0]) {
        maxmemory = args[0];
      } else if (key === "maxmemory-policy" && args[0]) {
        maxmemoryPolicy = args[0].toLowerCase();
      } else if (key === "port" && args[0]) {
        port = args[0];
      } else if (key === "tls-port" && args[0]) {
        tlsPort = args[0];
      }
    });

    if (bindVals.some(function (b) { return b === "0.0.0.0" || b === "*" || b === "::" || b === "-::"; })) {
      findings.push({
        rule_id: "VAL-001",
        severity: "CRITICAL",
        category: "Network Exposure",
        message: "Wildcard network bind detected (" + bindVals.join(" ") + "), exposing Valkey/Redis to all interfaces.",
        remediation: "Bind explicitly to loopback or private VPC IP (e.g., 'bind 127.0.0.1 10.0.1.15')."
      });
    }

    if (protectedMode === "no") {
      findings.push({
        rule_id: "VAL-002",
        severity: "CRITICAL",
        category: "Network Safety Net",
        message: "'protected-mode no' disables the built-in unauthenticated external connection safeguard.",
        remediation: "Keep 'protected-mode yes' enabled."
      });
    }

    const hasAclAuth = Boolean(aclfile) || users.some(function (u) {
      return u.length >= 2 && u[0] !== "default" && u.includes("on") && u.some(function (t) {
        return t.startsWith(">") || t.startsWith("#");
      });
    });
    if (!requirepass && !hasAclAuth) {
      findings.push({
        rule_id: "VAL-003",
        severity: "CRITICAL",
        category: "Authentication",
        message: "No authentication configured (missing requirepass, aclfile, or authenticated ACL users).",
        remediation: "Disable default user ('user default off') and configure least-privilege ACL users or aclfile."
      });
    }

    const defaultNopass = users.some(function (u) {
      return u[0] === "default" && u.includes("nopass") && !u.includes("off");
    });
    const weakPass = Boolean(requirepass && (requirepass.length < 16 || WEAK_PASSWORDS.has(requirepass.toLowerCase())));
    if (defaultNopass || weakPass) {
      const reasons = [];
      if (defaultNopass) reasons.push("active 'user default' with 'nopass'");
      if (weakPass) reasons.push("weak requirepass (length=" + requirepass.length + " < 16)");
      findings.push({
        rule_id: "VAL-004",
        severity: "HIGH",
        category: "Credential Strength",
        message: "Weak authentication policy: " + reasons.join(" and ") + ".",
        remediation: "Use 24+ char random passwords (or SHA-256 '#hash' ACLs) and set 'user default off'."
      });
    }

    const hasAclNoDangerous = users.some(function (u) { return u.includes("-@dangerous"); });
    const hasRenamedDangerous = Object.prototype.hasOwnProperty.call(renamedCmds, "FLUSHALL") &&
      Object.prototype.hasOwnProperty.call(renamedCmds, "CONFIG");
    if (!hasAclNoDangerous && !hasRenamedDangerous) {
      findings.push({
        rule_id: "VAL-005",
        severity: "HIGH",
        category: "Command Hardening",
        message: "Dangerous admin commands (FLUSHALL, CONFIG) are neither blocked by ACL '-@dangerous' nor disabled via rename-command.",
        remediation: "Restrict application ACL users with '-@dangerous' or disable FLUSHALL/FLUSHDB/CONFIG."
      });
    }

    if (!maxmemory || maxmemory === "0") {
      findings.push({
        rule_id: "VAL-006",
        severity: "HIGH",
        category: "Memory Safety",
        message: "Missing or unbounded 'maxmemory' (0 allows unbounded RAM growth and host OOMKills).",
        remediation: "Set an explicit memory cap (e.g., 'maxmemory 4gb' at ~75% of container/host RAM)."
      });
    }

    if (!maxmemoryPolicy || maxmemoryPolicy === "noeviction") {
      findings.push({
        rule_id: "VAL-007",
        severity: "MEDIUM",
        category: "Eviction Policy",
        message: "Eviction policy is '" + (maxmemoryPolicy || "unset") + "' (cache writes will fail with OOM errors at maxmemory).",
        remediation: "Configure an eviction policy such as 'maxmemory-policy allkeys-lru' or 'volatile-lfu'."
      });
    }

    if (port !== "0" && (!tlsPort || tlsPort === "0")) {
      findings.push({
        rule_id: "VAL-008",
        severity: "MEDIUM",
        category: "Transport Encryption",
        message: "Plaintext port (" + port + ") is enabled without 'tls-port' encryption.",
        remediation: "Enable TLS ('port 0', 'tls-port 6379', 'tls-cert-file', 'tls-key-file')."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "EXPOSED";

    return { directiveCount: rows.length, score: score, grade: grade, findings: findings };
  }

  function renderAudit(conf) {
    const report = auditConf(conf);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Directives: " + report.directiveCount;
    banner.className = "score-banner " + (report.grade === "HARDENED" ? "pass" : report.grade === "NEEDS_HARDENING" ? "warn" : "fail");
    banner.textContent = "Valkey / Redis Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 Valkey / Redis security, ACL, TLS & memory checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("confInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = SAMPLE_VULNERABLE;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_VULNERABLE;
    renderAudit(input.value);
  });
})();
