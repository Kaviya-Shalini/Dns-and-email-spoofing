async function getTabId() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      resolve(tabs?.[0]?.id);
    });
  });
}

async function loadInfo() {
  const tabId = await getTabId();
  if (!tabId) return;

  chrome.runtime.sendMessage({ type: "GET_BLOCK_INFO", tabId }, (resp) => {
    if (!resp?.ok || !resp.info) {
      document.getElementById("target").textContent =
        "Blocked navigation to a suspicious site.";
      return;
    }

    const { url, host } = resp.info;
    document.getElementById(
      "target"
    ).textContent = `Blocked navigation to: ${url} (host: ${host})`;

    // ✅ Proceed Anyway
    document.getElementById("proceedBtn").addEventListener("click", () => {
      chrome.runtime.sendMessage(
        { type: "PROCEED_ANYWAY", tabId, host, url },
        (res) => {
          if (chrome.runtime.lastError) {
            console.error("Runtime error:", chrome.runtime.lastError.message);
          } else if (!res?.ok) {
            console.error("Proceed failed:", res?.error);
          }
        }
      );
    });

    // ✅ Go Back
    document.getElementById("backBtn").addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "GO_BACK", tabId }, (res) => {
        if (chrome.runtime.lastError) {
          console.error("Runtime error:", chrome.runtime.lastError.message);
        } else if (!res?.ok) {
          console.error("GoBack failed:", res?.error);
        }
      });
    });
  });
}

loadInfo();
