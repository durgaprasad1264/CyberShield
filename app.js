const state = {
  mode: "url",
  latestReport: null,
  history: JSON.parse(localStorage.getItem("cybershield-history") || "[]")
};

const els = {
  urlTab: document.getElementById("urlTab"),
  emailTab: document.getElementById("emailTab"),
  form: document.getElementById("scanForm"),
  input: document.getElementById("scanInput"),
  label: document.getElementById("inputLabel"),
  sampleBtn: document.getElementById("sampleBtn"),
  clearBtn: document.getElementById("clearBtn"),
  scoreRing: document.getElementById("scoreRing"),
  scoreValue: document.getElementById("scoreValue"),
  riskLabel: document.getElementById("riskLabel"),
  summaryText: document.getElementById("summaryText"),
  meterFill: document.getElementById("meterFill"),
  linkCount: document.getElementById("linkCount"),
  flagCount: document.getElementById("flagCount"),
  safeCount: document.getElementById("safeCount"),
  findingsList: document.getElementById("findingsList"),
  indicatorList: document.getElementById("indicatorList"),
  historyList: document.getElementById("historyList"),
  historyCount: document.getElementById("historyCount"),
  clearHistoryBtn: document.getElementById("clearHistoryBtn"),
  downloadBtn: document.getElementById("downloadBtn"),
  copyBtn: document.getElementById("copyBtn")
};

const samples = {
  url: "https://secure-paypa1-login.example.com/verify?account=blocked&redirect=http://185.22.91.4/login",
  email: `Dear Customer,

Your bank account will be blocked today. Verify your KYC immediately using the secure link below:

http://bank-login-security.example.ru/verify?id=8891

Failure to act now may permanently suspend your account.

Regards,
Security Team`
};

function extractUrls(text) {
  const matches = text.match(/\bhttps?:\/\/[^\s<>"')]+/gi) || [];
  return [...new Set(matches.map((url) => url.replace(/[.,;!?]+$/, "")))];
}

function hasIpHost(hostname) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function safeParseUrl(raw) {
  try {
    const candidate = raw.includes("://") ? raw : `https://${raw}`;
    return new URL(candidate);
  } catch {
    return null;
  }
}

function normalizeHost(hostname) {
  return hostname.toLowerCase().replace(/^www\./, "");
}

function detectTyposquatting(hostname) {
  const brandPatterns = [
    { brand: "paypal", tests: [/paypa1/i, /paypai/i, /pay-pal/i] },
    { brand: "google", tests: [/g00gle/i, /goog1e/i, /gooogle/i] },
    { brand: "microsoft", tests: [/micros0ft/i, /rnicrosoft/i] },
    { brand: "amazon", tests: [/amaz0n/i, /arnazon/i] },
    { brand: "facebook", tests: [/faceb00k/i, /facebo0k/i] }
  ];

  return brandPatterns
    .filter((entry) => entry.tests.some((test) => test.test(hostname)))
    .map((entry) => entry.brand);
}

function analyzeSingleUrl(rawUrl) {
  const parsed = safeParseUrl(rawUrl);
  const findings = [];
  const indicators = [];
  let score = 0;

  if (!parsed) {
    return {
      score: 25,
      findings: [{
        type: "warn",
        title: "Invalid or unusual URL format",
        detail: "The input could not be parsed as a normal web URL."
      }],
      indicators
    };
  }

  const host = normalizeHost(parsed.hostname);
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  indicators.push(`domain: ${host}`);

  if (parsed.protocol !== "https:") {
    score += 18;
    findings.push({
      type: "risk",
      title: "Connection is not HTTPS",
      detail: "Login or payment pages without HTTPS are high risk."
    });
  } else {
    findings.push({
      type: "safe",
      title: "HTTPS is present",
      detail: "The URL uses encrypted transport, though HTTPS alone does not prove safety."
    });
  }

  if (hasIpHost(host)) {
    score += 22;
    findings.push({
      type: "risk",
      title: "IP address used instead of domain",
      detail: "Phishing links often hide identity by using a raw server IP address."
    });
  }

  if (host.length > 35) {
    score += 9;
    findings.push({
      type: "warn",
      title: "Long domain name",
      detail: "Very long domains are harder for users to inspect and may hide fake branding."
    });
  }

  const subdomainCount = host.split(".").length - 2;
  if (subdomainCount >= 2) {
    score += 10;
    findings.push({
      type: "warn",
      title: "Multiple subdomains",
      detail: "Attackers may place trusted words inside subdomains instead of the real domain."
    });
  }

  const riskyWords = ["login", "verify", "secure", "account", "bank", "wallet", "kyc", "update", "password", "blocked", "suspend"];
  const foundWords = riskyWords.filter((word) => `${host} ${pathAndQuery}`.includes(word));
  if (foundWords.length) {
    score += Math.min(24, foundWords.length * 5);
    findings.push({
      type: "warn",
      title: "Urgent account-related keywords",
      detail: `Found terms often used in phishing: ${foundWords.join(", ")}.`
    });
    foundWords.forEach((word) => indicators.push(`keyword: ${word}`));
  }

  if (parsed.search.length > 80) {
    score += 8;
    findings.push({
      type: "warn",
      title: "Long query string",
      detail: "Long query strings can be used for tracking, redirection, or hiding suspicious parameters."
    });
  }

  if (pathAndQuery.includes("http://") || pathAndQuery.includes("https://")) {
    score += 14;
    findings.push({
      type: "risk",
      title: "Nested URL or redirect pattern",
      detail: "A URL embedded inside another URL is commonly used to redirect victims."
    });
  }

  const typoBrands = detectTyposquatting(host);
  if (typoBrands.length) {
    score += 25;
    findings.push({
      type: "risk",
      title: "Possible typo-squatting",
      detail: `The domain resembles known brand names: ${typoBrands.join(", ")}.`
    });
  }

  const suspiciousTlds = [".ru", ".cn", ".tk", ".top", ".xyz", ".click", ".rest"];
  if (suspiciousTlds.some((tld) => host.endsWith(tld))) {
    score += 10;
    findings.push({
      type: "warn",
      title: "Higher-risk top-level domain",
      detail: "This TLD is frequently seen in disposable or suspicious campaigns."
    });
  }

  if (!findings.some((finding) => finding.type !== "safe")) {
    findings.push({
      type: "safe",
      title: "No major URL red flags found",
      detail: "The URL passed the local heuristic checks. Manual verification is still recommended."
    });
  }

  return { score: Math.min(100, score), findings, indicators };
}

function analyzeEmail(text) {
  const urls = extractUrls(text);
  const findings = [];
  const indicators = [];
  let score = 0;

  const urgentPatterns = [
    "act now", "blocked", "suspend", "immediately", "verify your", "failure to", "limited time",
    "password expires", "unauthorized", "kyc"
  ];
  const lower = text.toLowerCase();
  const urgentHits = urgentPatterns.filter((pattern) => lower.includes(pattern));

  if (urgentHits.length) {
    score += Math.min(25, urgentHits.length * 6);
    findings.push({
      type: "warn",
      title: "Urgency or fear language",
      detail: `Detected phrases often used to pressure victims: ${urgentHits.join(", ")}.`
    });
    urgentHits.forEach((hit) => indicators.push(`phrase: ${hit}`));
  }

  if (urls.length === 0) {
    findings.push({
      type: "safe",
      title: "No links found",
      detail: "This reduces phishing risk, but attachments and sender identity should still be checked."
    });
  }

  urls.forEach((url) => {
    const result = analyzeSingleUrl(url);
    score += Math.round(result.score * 0.65);
    findings.push(...result.findings.map((finding) => ({
      ...finding,
      title: `${finding.title} (${url})`
    })));
    indicators.push(...result.indicators);
  });

  const attachmentWords = ["invoice", "receipt", "statement", "document", ".zip", ".exe", ".scr", ".html"];
  const attachmentHits = attachmentWords.filter((word) => lower.includes(word));
  if (attachmentHits.length) {
    score += 12;
    findings.push({
      type: "warn",
      title: "Attachment-themed language",
      detail: `Detected attachment bait terms: ${attachmentHits.join(", ")}.`
    });
  }

  if (!urgentHits.length && urls.length === 0 && !attachmentHits.length) {
    findings.push({
      type: "safe",
      title: "No common phishing patterns found",
      detail: "The message does not contain common urgent language, links, or attachment bait."
    });
  }

  return {
    score: Math.min(100, score),
    findings,
    indicators,
    urls
  };
}

function buildReport(input) {
  const urls = state.mode === "url" ? [input.trim()] : extractUrls(input);
  const analysis = state.mode === "url" ? analyzeSingleUrl(input.trim()) : analyzeEmail(input);
  const safeSignals = analysis.findings.filter((finding) => finding.type === "safe").length;
  const riskySignals = analysis.findings.filter((finding) => finding.type !== "safe").length;
  const score = Math.max(0, Math.min(100, Math.round(analysis.score)));

  return {
    id: crypto.randomUUID(),
    mode: state.mode,
    input,
    score,
    label: getRiskLabel(score),
    summary: getSummary(score, state.mode),
    findings: analysis.findings,
    indicators: [...new Set(analysis.indicators)],
    urlCount: state.mode === "url" ? 1 : urls.length,
    safeSignals,
    riskySignals,
    createdAt: new Date().toISOString()
  };
}

function getRiskLabel(score) {
  if (score >= 70) return "High Risk";
  if (score >= 40) return "Medium Risk";
  if (score >= 15) return "Low Risk";
  return "Likely Safe";
}

function getRiskColor(score) {
  if (score >= 70) return "#c43b3b";
  if (score >= 40) return "#b76e00";
  return "#14804a";
}

function getSummary(score, mode) {
  const target = mode === "url" ? "URL" : "email";
  if (score >= 70) return `This ${target} contains multiple strong phishing indicators. Treat it as dangerous until verified through an official channel.`;
  if (score >= 40) return `This ${target} has suspicious signals. Do not click links or share credentials before manual verification.`;
  if (score >= 15) return `This ${target} has minor warning signs. Review the explanation before trusting it.`;
  return `This ${target} did not trigger major local phishing checks. Continue to verify sender and destination manually.`;
}

function renderReport(report) {
  const color = getRiskColor(report.score);
  els.scoreValue.textContent = report.score;
  els.riskLabel.textContent = report.label;
  els.summaryText.textContent = report.summary;
  els.meterFill.style.width = `${report.score}%`;
  els.meterFill.style.background = color;
  els.scoreRing.style.background = `conic-gradient(${color} ${report.score * 3.6}deg, #e5e7eb 0deg)`;
  els.linkCount.textContent = report.urlCount;
  els.flagCount.textContent = report.riskySignals;
  els.safeCount.textContent = report.safeSignals;

  els.findingsList.innerHTML = "";
  report.findings.forEach((finding) => {
    const li = document.createElement("li");
    li.className = `finding ${finding.type}`;
    li.innerHTML = `<strong>${escapeHtml(finding.title)}</strong><span>${escapeHtml(finding.detail)}</span>`;
    els.findingsList.appendChild(li);
  });

  els.indicatorList.innerHTML = "";
  if (report.indicators.length === 0) {
    els.indicatorList.innerHTML = '<p class="muted">No indicators extracted.</p>';
  } else {
    report.indicators.forEach((indicator) => {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = indicator;
      els.indicatorList.appendChild(chip);
    });
  }
}

function saveReport(report) {
  state.history = [report, ...state.history].slice(0, 12);
  localStorage.setItem("cybershield-history", JSON.stringify(state.history));
  renderHistory();
}

function renderHistory() {
  els.historyCount.textContent = `${state.history.length} scans saved`;
  els.historyList.innerHTML = "";

  if (!state.history.length) {
    els.historyList.innerHTML = '<p class="muted">History is stored only in this browser.</p>';
    return;
  }

  state.history.forEach((item) => {
    const div = document.createElement("div");
    div.className = "history-item";
    const date = new Date(item.createdAt).toLocaleString();
    div.innerHTML = `
      <span class="history-score" style="color:${getRiskColor(item.score)}">${item.score}/100 - ${escapeHtml(item.label)}</span>
      <span>${escapeHtml(item.mode.toUpperCase())} scan - ${escapeHtml(date)}</span>
      <button type="button">View report</button>
    `;
    div.querySelector("button").addEventListener("click", () => {
      state.latestReport = item;
      renderReport(item);
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    els.historyList.appendChild(div);
  });
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function setMode(mode) {
  state.mode = mode;
  els.urlTab.classList.toggle("active", mode === "url");
  els.emailTab.classList.toggle("active", mode === "email");
  els.label.textContent = mode === "url" ? "Paste a suspicious URL" : "Paste suspicious email text";
  els.input.placeholder = mode === "url" ? samples.url : samples.email;
  els.input.value = "";
}

function reportToText(report) {
  const findings = report.findings.map((finding, index) => `${index + 1}. [${finding.type}] ${finding.title}: ${finding.detail}`).join("\n");
  const indicators = report.indicators.length ? report.indicators.join(", ") : "None";
  return `CyberShield Security Report
Date: ${new Date(report.createdAt).toLocaleString()}
Scan Type: ${report.mode}
Risk Score: ${report.score}/100
Risk Level: ${report.label}
Summary: ${report.summary}

Indicators:
${indicators}

Findings:
${findings}
`;
}

els.form.addEventListener("submit", (event) => {
  event.preventDefault();
  const input = els.input.value.trim();
  if (!input) {
    els.input.focus();
    return;
  }
  const report = buildReport(input);
  state.latestReport = report;
  renderReport(report);
  saveReport(report);
});

els.urlTab.addEventListener("click", () => setMode("url"));
els.emailTab.addEventListener("click", () => setMode("email"));
els.sampleBtn.addEventListener("click", () => {
  els.input.value = samples[state.mode];
});
els.clearBtn.addEventListener("click", () => {
  els.input.value = "";
  els.input.focus();
});
els.clearHistoryBtn.addEventListener("click", () => {
  state.history = [];
  localStorage.removeItem("cybershield-history");
  renderHistory();
});
els.downloadBtn.addEventListener("click", () => {
  if (!state.latestReport) return;
  const blob = new Blob([reportToText(state.latestReport)], { type: "text/plain" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `cybershield-report-${state.latestReport.id.slice(0, 8)}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
});
els.copyBtn.addEventListener("click", async () => {
  if (!state.latestReport) return;
  await navigator.clipboard.writeText(reportToText(state.latestReport));
  els.copyBtn.textContent = "Copied";
  setTimeout(() => {
    els.copyBtn.textContent = "Copy Summary";
  }, 1200);
});

renderHistory();
