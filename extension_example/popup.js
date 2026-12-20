const badge = document.getElementById("verdictBadge");
const content = document.getElementById("content");

chrome.storage.local.get("lastScan", ({ lastScan }) => {
  if (!lastScan) return;

  const v = (lastScan.verdict || "unknown").toLowerCase();
  badge.textContent = v;
  badge.className = `badge ${v}`;

  const detectionsHtml = lastScan.detections?.length
    ? `<ul>${lastScan.detections
        .map((d) => `<li><strong>${d.type}</strong> (${d.severity})</li>`)
        .join("")}</ul>`
    : "";

  content.innerHTML = `
    <div class="url">${lastScan.url}</div>
    <div class="row"><span>Risk Score</span><strong>${lastScan.risk_score}/100</strong></div>
    ${lastScan.confidence !== null ? `<div class="row"><span>Confidence</span><strong>${lastScan.confidence}</strong></div>` : ""}
    <div class="row"><span>Scanned At</span><span>${lastScan.timestamp}</span></div>
    ${detectionsHtml}
  `;
});
