const DEFAULT_PROTECTED = [
  "google.com","youtube.com","facebook.com","x.com","twitter.com","instagram.com",
  "whatsapp.com","amazon.in","amazon.com","flipkart.com","netflix.com","hotstar.com",
  "spotify.com","icicibank.com","hdfcbank.com","sbi.co.in","axisbank.com","paytm.com",
  "bookmyshow.com","irctc.co.in","reddit.com","linkedin.com","zomato.com","swiggy.com"
];

const DEFAULT_SETTINGS = {
  enabled: true,
  levenshteinThreshold: 2,
  maxLabelInsertions: 2,
  watchRedirects: true,
  protectedDomains: DEFAULT_PROTECTED,
  whitelist: []
};

async function getSettings() {
  const s = (await chrome.storage.local.get("settings")).settings || {};
  return Object.assign({}, DEFAULT_SETTINGS, s);
}
async function setSettings(s) {
  await chrome.storage.local.set({ settings: s });
}

async function setSession(key, value) {
  try {
    await chrome.storage.session.set({ [key]: value });
  } catch (e) {
    await chrome.storage.local.set({ [key]: value });
  }
}
async function getSession(key) {
  try {
    const v = (await chrome.storage.session.get(key))[key];
    if (v !== undefined) return v;
  } catch (e) {}
  return (await chrome.storage.local.get(key))[key];
}
async function removeSession(key) {
  try {
    await chrome.storage.session.remove(key);
  } catch {
    await chrome.storage.local.remove(key);
  }
}

function domainOf(urlStr) {
  try {
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return "";
  }
}
function baseDomain(hostname) {
  const parts = hostname.split(".");
  if (parts.length <= 2) return hostname;
  const last = parts[parts.length - 1];
  const secondLast = parts[parts.length - 2];
  const slds = new Set(["co","com","gov","ac","net","org","edu"]);
  if (slds.has(secondLast) && parts.length >= 3) return parts.slice(-3).join(".");
  return parts.slice(-2).join(".");
}
function isPunycode(host) {
  return host.split(".").some(l => l.startsWith("xn--"));
}
function normalizeLabel(label) {
  return label.replace(/^www\d*\./, "").replace(/[\-_.]/g, "");
}
function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (!m) return n; if (!n) return m;
  const dp = new Array(n + 1);
  for (let j = 0; j <= n; j++) dp[j] = j;
  for (let i = 1; i <= m; i++) {
    let prev = i - 1; dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const tmp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = tmp;
    }
  }
  return dp[n];
}
const CONFUSABLES = {
  "0":"o","1":"l","3":"e","5":"s","7":"t",
  "¡":"i","Ⅰ":"i","Ｉ":"i","í":"i","ì":"i","į":"i","ï":"i","ı":"i",
  "а":"a","à":"a","á":"a","â":"a","ä":"a","ɑ":"a","Α":"a","А":"a",
  "е":"e","é":"e","è":"e","ê":"e","ë":"e","Ε":"e","Е":"e",
  "о":"o","ó":"o","ò":"o","ô":"o","ö":"o","Ο":"o","О":"o",
  "с":"c","ϲ":"c",
  "р":"p","Ρ":"p",
  "к":"k","Κ":"k",
  "н":"h","Η":"h",
  "х":"x","Χ":"x",
  "у":"y","Υ":"y"
};
function squashConfusables(s) {
  return s.split("").map(ch => CONFUSABLES[ch] || ch).join("");
}

function isLookalike(host, protectedHost, settings) {
  const baseH = baseDomain(host);
  const baseP = baseDomain(protectedHost);
  if (baseH === baseP) return false;
  if ((settings.whitelist||[]).includes(baseH)) return false;
  if (isPunycode(host)) return true;

  const lh = normalizeLabel(host.split(".")[0]);
  const lp = normalizeLabel(protectedHost.split(".")[0]);
  const lh2 = squashConfusables(lh);
  const lp2 = squashConfusables(lp);
  const dist = levenshtein(lh2, lp2);

  if (dist <= (settings.levenshteinThreshold ?? 2)) {
    if (Math.abs(lh2.length - lp2.length) <= (settings.maxLabelInsertions ?? 2)) {
      if (baseH !== baseP) return true;
    }
  }
  if (lh2 === lp2 && baseH.split(".").slice(0, -1).join(".") === baseP.split(".").slice(0, -1).join(".")) {
    if (baseH !== baseP) return true;
  }
  return false;
}

function ruleIdFor(host) {
  let hash = 0;
  for (let i = 0; i < host.length; i++) hash = ((hash << 5) - hash) + host.charCodeAt(i), hash |= 0;
  return Math.abs(hash % 2000000000) + 1000;
}

async function ensureRedirectRule(host) {
  const id = ruleIdFor(host);
  const addRules = [{
    id,
    priority: 1,
    action: { type: "redirect", redirect: { extensionPath: "/warning.html" } },
    condition: {
      urlFilter: "||" + host + "^",
      resourceTypes: ["main_frame"]
    }
  }];
  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules,
    removeRuleIds: []
  });
  return id;
}
async function removeRedirectRule(host) {
  const id = ruleIdFor(host);
  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [],
    removeRuleIds: [id]
  });
}

const tabState = new Map();

chrome.runtime.onInstalled.addListener(async () => {
  const s = await getSettings();
  await setSettings(s);
  console.log("[DNS Guardian] Installed with defaults.");
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabState.delete(tabId);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0 && details.url) {
    const host = domainOf(details.url);
    const st = tabState.get(details.tabId) || {chain: []};
    st.chain.push(host);
    st.lastHost = host;
    tabState.set(details.tabId, st);
  }
});

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  try {
    if (details.frameId !== 0) return;
    const settings = await getSettings();
    if (!settings.enabled) return;
    const url = details.url;
    const host = domainOf(url);
    if (!host) return;

    const baseH = baseDomain(host);
    if ((settings.whitelist||[]).includes(baseH)) return;

    let suspicious = false;
    for (const p of (settings.protectedDomains||[])) {
      if (isLookalike(host, p, settings)) { suspicious = true; break; }
    }
    if (!suspicious && settings.watchRedirects) {
      const st = tabState.get(details.tabId);
      if (st && st.lastHost && st.lastHost !== host) {
        if (isPunycode(host)) suspicious = true;
        else {
          for (const p of (settings.protectedDomains||[])) {
            if (isLookalike(host, p, settings)) { suspicious = true; break; }
          }
        }
      }
    }

    if (suspicious) {
      await setSession(`pendingBlock:${details.tabId}`, { url, host, ts: Date.now() });
      await ensureRedirectRule(host);
      try { await chrome.tabs.update(details.tabId, { url }); } catch {}
      console.log("[DNS Guardian] Suspicious domain blocked:", host);
    }
  } catch (e) {
    console.error("[DNS Guardian] Error in onBeforeNavigate:", e);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg?.type === "GET_BLOCK_INFO") {
        const key = `pendingBlock:${msg.tabId}`;
        const info = await getSession(key);
        sendResponse({ ok: true, info });
      }
      else if (msg?.type === "PROCEED_ANYWAY") {
        const { host, url } = msg;
        const s = await getSettings();
        if (!Array.isArray(s.whitelist)) s.whitelist = [];
        s.whitelist.push(baseDomain(host));
        await setSettings(s);
        await removeRedirectRule(host);
        setTimeout(() => chrome.tabs.update(sender.tab.id, { url }), 250);
        sendResponse({ ok: true });
      }
      else if (msg?.type === "GO_BACK") {
        await chrome.tabs.update(sender.tab.id, { url: "https://www.google.com" });
        sendResponse({ ok: true });
      }
    } catch (e) {
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true;
});
