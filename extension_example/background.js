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
  if (result.verdict === "malicious" || result.verdict === "suspicious") {
    chrome.notifications.create({
      type: "basic",
      title: `Phishing Guard: ${result.verdict.toUpperCase()} (${result.risk_score}/100)`,
      message: result.recommended_action || "Potentially unsafe URL detected.",
    });
  }
});
