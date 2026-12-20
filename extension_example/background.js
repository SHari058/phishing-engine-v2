const ENGINE_API = "http://127.0.0.1:8001/api/v1/scan";

async function checkUrlBeforeNavigation(url) {
  try {
    const resp = await fetch(ENGINE_API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, inspect_page: false }),
    });
    if (!resp.ok) return { verdict: "unknown", reason: `HTTP ${resp.status}` };
    return await resp.json();
  } catch (err) {
    return { verdict: "unknown", reason: "Engine unreachable" };
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !details.url.startsWith("http")) return;

  const result = await checkUrlBeforeNavigation(details.url);

  // Store the latest scan for the toolbar popup
  chrome.storage.local.set({
    lastScan: {
      url: details.url,
      verdict: result.verdict || "unknown",
      risk_score: result.risk_score ?? 0,
      confidence: result.confidence ?? null,
      detections: Array.isArray(result.detections) ? result.detections.slice(0, 3) : [],
      timestamp: new Date().toLocaleTimeString(),
    },
  });

  if (result.verdict === "malicious") {
    const blockedUrl =
      chrome.runtime.getURL("blocked.html") +
      `?url=${encodeURIComponent(details.url)}` +
      `&verdict=${encodeURIComponent(result.verdict)}` +
      `&score=${encodeURIComponent(result.risk_score ?? 100)}`;

    chrome.tabs.update(details.tabId, { url: blockedUrl });
  }
});
