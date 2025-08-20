
const DEFAULTS = {
  enabled: true,
  levenshteinThreshold: 2,
  maxLabelInsertions: 2,
  watchRedirects: true,
  protectedDomains: [],
  whitelist: []
};

async function loadSettings() {
  const stored = await chrome.storage.local.get("settings");
  return Object.assign({}, DEFAULTS, stored.settings || {});
}

function renderList(el, items, onDel) {
  el.innerHTML = "";
  items.forEach((dom, idx) => {
    const pill = document.createElement("span");
    pill.className = "pill";
    pill.textContent = dom + " ";
    const b = document.createElement("button");
    b.textContent = "×";
    b.addEventListener("click", () => onDel(idx));
    pill.appendChild(b);
    el.appendChild(pill);
  });
}

async function init() {
  const s = await loadSettings();
  document.getElementById("enabled").checked = !!s.enabled;
  document.getElementById("lev").value = s.levenshteinThreshold ?? 2;
  document.getElementById("ins").value = s.maxLabelInsertions ?? 2;
  document.getElementById("redirects").checked = !!s.watchRedirects;

  const protList = document.getElementById("protList");
  const whiteList = document.getElementById("whiteList");

  function refresh() {
    renderList(protList, s.protectedDomains || [], (idx) => {
      s.protectedDomains.splice(idx, 1);
      refresh();
    });
    renderList(whiteList, s.whitelist || [], (idx) => {
      s.whitelist.splice(idx, 1);
      refresh();
    });
  }
  refresh();

  document.getElementById("addProt").addEventListener("click", () => {
    const v = document.getElementById("protInput").value.trim().toLowerCase();
    if (v && !s.protectedDomains.includes(v)) s.protectedDomains.push(v);
    document.getElementById("protInput").value = "";
    refresh();
  });

  document.getElementById("addWhite").addEventListener("click", () => {
    const v = document.getElementById("whiteInput").value.trim().toLowerCase();
    if (v && !s.whitelist.includes(v)) s.whitelist.push(v);
    document.getElementById("whiteInput").value = "";
    refresh();
  });

  document.getElementById("save").addEventListener("click", async () => {
    s.enabled = document.getElementById("enabled").checked;
    s.levenshteinThreshold = Number(document.getElementById("lev").value) || 2;
    s.maxLabelInsertions = Number(document.getElementById("ins").value) || 2;
    s.watchRedirects = document.getElementById("redirects").checked;
    await chrome.storage.local.set({ settings: s });
    alert("Saved");
  });

  document.getElementById("reset").addEventListener("click", async () => {
    await chrome.storage.local.remove("settings");
    location.reload();
  });
}

init();
