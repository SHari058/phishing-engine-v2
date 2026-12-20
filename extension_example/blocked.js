const params = new URLSearchParams(window.location.search);
document.getElementById("url").textContent = params.get("url") || "Unknown";
document.getElementById("verdict").textContent = (params.get("verdict") || "malicious").toUpperCase();
document.getElementById("score").textContent = params.get("score") || "N/A";
document.getElementById("backBtn").addEventListener("click", () => history.back());
