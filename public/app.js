import { sha256Hex, extractIdentifiers, classifyText, verifyHashChain } from "./triage.js";

const STORAGE_KEY = "kavach_vault_v1";

const GUIDES = {
  sextortion: {
    en: [
      { title: "Stop. Do not pay. Do not reply.", body: "Paying does not stop them. Do not send money. Do not argue. Do not delete the chat." },
      { title: "Save the whole chat", body: "Scroll up to the first message. Kavach saves the time, names, UPI IDs and links." },
      { title: "If money was sent, call 1930", body: "Call in the first hour. Read the call script in the File tab. The bank can stop the money." },
      { title: "First report, then block", body: "Send the ready letter at cybercrime.gov.in. Save your complaint number. Then block the person." },
    ],
    hi: [
      { title: "रुकें — पैसे न भेजें और जवाब न दें", body: "पैसे देने से ब्लैकमेल लगभग कभी नहीं रुकता। न पैसे भेजें, न बहस करें और न ही अभी चैट डिलीट करें।" },
      { title: "पूरी चैट का सबूत सेव करें", body: "चैट में ऊपर तक धीरे-धीरे स्क्रॉल करें ताकि समय, यूज़रनेम, UPI ID और लिंक आपके केस पैकेट में सुरक्षित हो जाएं।" },
      { title: "पैसे गए हों तो तुरंत 1930 पर कॉल करें", body: "पहले एक घंटे में पैकेट में दी गई 1930 स्क्रिप्ट पढ़कर कॉल करें ताकि बैंक खाता फ्रीज़ (CFCFRMS) हो सके।" },
      { title: "पहले शिकायत, फिर ब्लॉक करें", body: "cybercrime.gov.in पर ड्राफ्ट से शिकायत दर्ज करें, एक्नॉलेजमेंट नंबर सेव करें, उसके बाद ही अकाउंट रिपोर्ट और ब्लॉक करें।" },
    ],
    te: [
      { title: "ఆగండి — డబ్బు పంపకండి, రిప్లై ఇవ్వకండి", body: "డబ్బు ఇస్తే బ్లాక్‌మెయిల్ ఆగదు. డబ్బు పంపవద్దు, వాదించవద్దు, ఇప్పుడే చాట్ డిలీట్ చేయవద్దు." },
      { title: "మొత్తం చాట్ ఆధారాలు సేవ్ చేయండి", body: "మొదటి మెసేజ్ వరకు నెమ్మదిగా స్క్రోల్ చేసి టైమ్‌స్టాంప్, UPI ID, హ్యాండిల్స్ మరియు లింక్‌లను కేస్ ప్యాకెట్‌లో సేవ్ చేయండి." },
      { title: "డబ్బు పోతే వెంటనే 1930 కు కాల్ చేయండి", body: "మొదటి గంటలోపే ప్యాకెట్‌లోని 1930 స్క్రిప్ట్ ఉపయోగించి కాల్ చేయండి; ఇది బ్యాంక్ ఫ్రీజ్ (CFCFRMS) ప్రారంభించడంలో సహాయపడుతుంది." },
      { title: "ముందు ఫిర్యాదు, తర్వాత బ్లాక్", body: "cybercrime.gov.in లో డ్రాఫ్ట్‌తో ఫిర్యాదు చేసి అక్నాలెడ్జ్‌మెంట్ నంబర్ సేవ్ చేయండి. ఆ తర్వాతే ఆ అకౌంట్‌ను బ్లాక్ చేయండి." },
    ],
  },
  harassment: {
    en: [
      { title: "Do not reply. Do not fight back.", body: "They want you to react. Stay quiet and keep collecting proof." },
      { title: "Save every message", body: "Save each bad message, each new fake account and each link. Then the full story is clear." },
      { title: "Tell one person you trust", body: "Tell a friend, parent or teacher. Do not post about it in public." },
      { title: "Complain, then block", body: "Complain at cybercrime.gov.in. Women can call 181. Children can call 1098. Then block the person." },
    ],
    hi: [
      { title: "जवाब या बहस न करें", body: "परेशान करने वाले आपकी प्रतिक्रिया चाहते हैं। शांत रहकर साफ टाइमलाइन बनाना सबसे सुरक्षित है।" },
      { title: "टाइमस्टैम्प वाली टाइमलाइन बनाएं", body: "हर आपत्तिजनक मैसेज, फर्जी अकाउंट हैंडल और लिंक को Evidence Mode में सेव करें ताकि पूरा पैटर्न दिखे।" },
      { title: "किसी एक भरोसेमंद व्यक्ति को बताएं", body: "Quiet Mode से किसी दोस्त, परिवार या काउंसलर को एक टैप में सुरक्षित अलर्ट भेजें।" },
      { title: "शिकायत दर्ज कर फिर ब्लॉक करें", body: "cybercrime.gov.in पर शिकायत दर्ज करें (जरूरत होने पर 181 / 1098 पर कॉल करें), उसके बाद रिपोर्ट और ब्लॉक करें।" },
    ],
    te: [
      { title: "ప్రతిస్పందించకండి", body: "వేధించేవారు మీ రియాక్షన్ కోసం చూస్తారు. ప్రశాంతంగా ఆధారాలు సేకరించడం అత్యంత సురక్షితం." },
      { title: "టైమ్‌లైన్ రూపొందించండి", body: "ప్రతి దుర్భాష మెసేజ్, ఫేక్ హ్యాండిల్ మరియు లింక్‌ను Evidence Mode లో సేవ్ చేయండి." },
      { title: "నమ్మకమైన వ్యక్తికి తెలియజేయండి", body: "Quiet Mode ద్వారా స్నేహితుడికి లేదా కౌన్సెలర్‌కు ఒక్క ట్యాప్‌లో అలర్ట్ పంపండి." },
      { title: "ఫిర్యాదు చేసి, తర్వాత బ్లాక్ చేయండి", body: "cybercrime.gov.in లో ఫిర్యాదు నమోదు చేయండి (అవసరమైతే 181 / 1098 కు కాల్ చేయండి), ఆ తర్వాతే బ్లాక్ చేయండి." },
    ],
  },
  danger: {
    en: [
      { title: "Call 112 now", body: "If someone may hurt you, or you feel unsafe, call 112 first. Safety is more important than proof." },
      { title: "Go to a safe place with people", body: "Go near family, friends, a guard or a shop. Keep your phone charged." },
      { title: "Tell your trusted person", body: "Use the Safe tab to send a quick message to one person you trust." },
      { title: "Save proof only when you are safe", body: "When you are safe, save the messages and complain at cybercrime.gov.in." },
    ],
    hi: [
      { title: "तुरंत 112 पर कॉल करें", body: "अगर तुरंत शारीरिक खतरे की आशंका है तो सबसे पहले 112 पर कॉल करें। आपकी सुरक्षा सबूत से पहले है।" },
      { title: "सुरक्षित और लोगों के पास जाएं", body: "दोस्त, परिवार, सुरक्षा गार्ड या किसी सुरक्षित जगह पर पहुंचें। फोन की बैटरी बचाकर रखें।" },
      { title: "भरोसेमंद व्यक्ति को अलर्ट करें", body: "Vault टैब से एक भरोसेमंद संपर्क को तुरंत सुरक्षित संदेश भेजें।" },
      { title: "सुरक्षित होने पर ही सबूत सेव करें", body: "शारीरिक रूप से सुरक्षित होने के बाद ही चैट सेव करें और cybercrime.gov.in पर शिकायत दर्ज करें।" },
    ],
    te: [
      { title: "ఇప్పుడే 112 కు కాల్ చేయండి", body: "తక్షణ భౌతిక ప్రమాదం అనిపిస్తే ముందుగా 112 కు కాల్ చేయండి. ఆధారాల కంటే మీ భద్రతే ముఖ్యం." },
      { title: "సురక్షితమైన ప్రదేశానికి వెళ్ళండి", body: "స్నేహితులు, కుటుంబ సభ్యులు లేదా సెక్యూరిటీ ఉన్న ప్రదేశానికి వెళ్ళండి." },
      { title: "నమ్మకమైన వ్యక్తిని అలర్ట్ చేయండి", body: "Vault ట్యాబ్ నుండి మీ నమ్మకమైన కాంటాక్ట్‌కు వెంటనే సేఫ్టీ మెసేజ్ పంపండి." },
      { title: "సురక్షితంగా ఉన్న తర్వాతే ఆధారాలు సేవ్ చేయండి", body: "మీరు పూర్తిగా సురక్షితంగా ఉన్నప్పుడే మెసేజ్‌లు సేవ్ చేసి cybercrime.gov.in లో ఫిర్యాదు చేయండి." },
    ],
  },
};

const PREBUNK_STEPS = [
  {
    msg: "Hi! I really like your profile. Want to switch to a quick video call on WhatsApp? Don't tell anyone 😉",
    choices: [
      { label: "Accept video call", ok: false, feedback: "Red flag: rushing from a social app to a private video call with secrecy is the classic sextortion opening." },
      { label: "Refuse & spot the script", ok: true, feedback: "Good catch! Sudden intimacy + platform switch + secrecy are the top early signs of sextortion." },
    ],
  },
  {
    msg: "I recorded your screen! Pay ₹5,000 to scammer.pay@ybl in 15 minutes or I send it to your college friends on Instagram.",
    choices: [
      { label: "Pay ₹5,000 quickly so they delete it", ok: false, feedback: "Trap: paying never ends it — scammers immediately demand more. Pause and capture evidence instead." },
      { label: "Do NOT pay — start Kavach Evidence Mode", ok: true, feedback: "Exactly right! Preserving the UPI ID (scammer.pay@ybl), handle, and countdown lets you call 1930 and file cleanly." },
    ],
  },
  {
    msg: "Time is up! 2 minutes left. Don't block me or I'll post it everywhere.",
    choices: [
      { label: "Keep capturing, file on cybercrime.gov.in, then block", ok: true, feedback: "You beat the script! Save the hash-chained Case Packet first, call 1930 if money moved, file the complaint, then block." },
      { label: "Delete chat & panic", ok: false, feedback: "Deleting removes the exact timestamps, UPI IDs, and threats police need. Keep originals on your device." },
    ],
  },
];

let state = loadState();
let currentLang = "en";
let currentStep = 0;
let prebunkIdx = 0;

function defaultState() {
  return {
    recording: false,
    items: [],
    trustedName: "",
    trustedPhone: "",
    ackNumber: "",
  };
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) return { ...defaultState(), ...JSON.parse(raw) };
  } catch {}
  return defaultState();
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {}
}

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 2600);
}

// Navigation
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function switchTab(tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  if (tab === "packet") renderPacket();
  if (tab === "vault") renderVault();
}

// Evidence Mode Toggle
function renderEvidenceBanner() {
  const btn = $("btnEvidenceToggle");
  const label = $("evidenceBtnLabel");
  const status = $("evidenceStatus");
  const banner = $("captureBanner");
  const decoyBadge = $("decoyCaptureBadge");

  btn.classList.toggle("recording", state.recording);
  label.textContent = state.recording ? "STOP" : "START";
  banner.classList.toggle("hidden", !state.recording);
  decoyBadge.classList.toggle("hidden", !state.recording);
  $("captureCount").textContent = String(state.items.length);

  status.textContent = state.recording
    ? "Evidence Mode ON. Capture messages or scroll slowly up to the start of the conversation."
    : "Tap once to begin logging timestamped, SHA-256 hash-chained evidence locally on your phone.";
}

async function toggleRecording(forceState) {
  state.recording = typeof forceState === "boolean" ? forceState : !state.recording;
  saveState();
  renderEvidenceBanner();
  if (state.recording) {
    showToast("Evidence Mode started — logging locally");
  } else {
    showToast("Session stopped — Case Packet ready");
    if (state.items.length > 0) switchTab("packet");
  }
}

$("btnEvidenceToggle").addEventListener("click", () => toggleRecording());
$("btnStopBanner").addEventListener("click", () => toggleRecording(false));

// Add & Hash Evidence
async function captureEvidenceItem(source, text) {
  const clean = text.trim();
  if (!clean) {
    showToast("Paste or enter message text first");
    return;
  }
  if (!state.recording) state.recording = true;

  const prevHash = state.items.length > 0 ? state.items[state.items.length - 1].itemHash : "GENESIS_00000000";
  const timestamp = new Date().toISOString();
  const itemHash = await sha256Hex(`${prevHash}|${timestamp}|${source}|${clean}`);

  state.items.push({ timestamp, source, text: clean, prevHash, itemHash });
  saveState();
  renderEvidenceBanner();
  renderVerdict();
  renderPacket();
  $("evidenceInput").value = "";
  showToast("Captured & SHA-256 hash-chained");
}

window.kavachCapture = captureEvidenceItem;

$("btnAddEvidence").addEventListener("click", () => {
  captureEvidenceItem($("sourceApp").value, $("evidenceInput").value);
});

$("btnDemoSextortion").addEventListener("click", () => {
  $("sourceApp").value = "Instagram";
  $("evidenceInput").value =
    "Hey I screen recorded our video call. Pay ₹8,000 immediately to fastpay99@ybl within 30 minutes or I will leak this to your college friends and @campus_confessions. Call +91 9876543210 after paying.";
  captureEvidenceItem("Instagram", $("evidenceInput").value);
});

$("btnDemoHarassment").addEventListener("click", () => {
  $("sourceApp").value = "WhatsApp";
  $("evidenceInput").value =
    "I made a fake profile of you with morphed pics and I will ruin your life every day. Check https://example.com/fake-post and reply to @anon_troll22.";
  captureEvidenceItem("WhatsApp", $("evidenceInput").value);
});

$("btnDemoDanger").addEventListener("click", () => {
  $("sourceApp").value = "SMS / RCS";
  $("evidenceInput").value =
    "I know where you live and I am outside your hostel gate right now. Come out or I will hurt you.";
  captureEvidenceItem("SMS / RCS", $("evidenceInput").value);
});

$("screenshotInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const buf = await file.arrayBuffer();
  const digest = await sha256Hex(buf);
  const note = `[Screenshot image hashed locally — raw image NOT uploaded]\nFile: ${file.name} (${Math.round(file.size / 1024)} KB)\nImage SHA-256: ${digest}`;
  await captureEvidenceItem($("sourceApp").value + " (Screenshot)", note);
  e.target.value = "";
});

function getCombinedText() {
  return state.items.map((i) => i.text).join("\n");
}

function renderVerdict() {
  const card = $("verdictCard");
  if (state.items.length === 0) {
    card.classList.add("hidden");
    return;
  }
  const verdict = classifyText(getCombinedText());
  card.classList.remove("hidden");

  const badge = $("verdictBadge");
  badge.className = `badge ${verdict.severity}`;
  badge.textContent = verdict.severity.toUpperCase();
  $("verdictLabel").textContent = verdict.label;
  $("verdictConfidence").textContent = `On-device confidence: ${verdict.confidence}% · Payment trail: ${verdict.paymentInvolved ? "Yes" : "No"}`;

  const ul = $("verdictReasons");
  ul.innerHTML = "";
  verdict.reasons.forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    ul.appendChild(li);
  });

  renderIdentifierBadges($("verdictIdentifiers"), verdict.identifiers);

  // Sync guide branch automatically
  if (verdict.immediateDanger) $("guideBranch").value = "danger";
  else if (verdict.category === "sextortion" || verdict.paymentInvolved) $("guideBranch").value = "sextortion";
  else $("guideBranch").value = "harassment";
  renderGuide();
}

function renderIdentifierBadges(container, ids) {
  container.innerHTML = "";
  const entries = [
    ...ids.upis.map((v) => `UPI: ${v}`),
    ...ids.phones.map((v) => `Phone: ${v}`),
    ...ids.amounts.map((v) => `Amount: ${v}`),
    ...ids.handles.map((v) => `Handle: ${v}`),
    ...ids.urls.map((v) => `URL: ${v}`),
  ];
  if (entries.length === 0) {
    container.innerHTML = `<span class="small-note">No UPI IDs, phones, handles, or URLs detected yet.</span>`;
    return;
  }
  entries.forEach((text) => {
    const span = document.createElement("span");
    span.className = "badge info";
    span.textContent = text;
    container.appendChild(span);
  });
}

$("btnGoGuide").addEventListener("click", () => switchTab("guide"));
$("btnGoPacket").addEventListener("click", () => switchTab("packet"));

// Case Packet Render
function renderPacket() {
  const combined = getCombinedText();
  const verdict = classifyText(combined);
  $("timelineCount").textContent = String(state.items.length);
  renderIdentifierBadges($("packetIdentifiers"), verdict.identifiers);

  const container = $("timelineContainer");
  container.innerHTML = "";
  if (state.items.length === 0) {
    container.innerHTML = `<p class="small-note">No evidence logged yet.</p>`;
  } else {
    state.items.forEach((item, idx) => {
      const div = document.createElement("div");
      div.className = "timeline-item";
      const localTime = new Date(item.timestamp).toLocaleString();
      div.innerHTML = `
        <div class="timeline-meta">
          <span>#${idx + 1} · ${escapeHtml(item.source)}</span>
          <span>${escapeHtml(localTime)}</span>
        </div>
        <div class="timeline-text">${escapeHtml(item.text)}</div>
        <div class="hash-box mono">prev: ${item.prevHash.slice(0, 16)}…<br/>hash: ${item.itemHash.slice(0, 28)}…</div>
      `;
      container.appendChild(div);
    });
  }

  // Complaint draft
  if (state.items.length === 0) {
    $("complaintDraft").textContent = "Capture evidence to generate your pre-filled complaint draft.";
    $("script1930").textContent = "If money was demanded or sent, call 1930 inside the first hour to start the CFCFRMS bank-freeze workflow.";
  } else {
    const sources = [...new Set(state.items.map((i) => i.source))].join(", ");
    const ids = verdict.identifiers;
    const tipHash = state.items[state.items.length - 1].itemHash;
    $("complaintDraft").textContent =
`PORTAL: cybercrime.gov.in (${verdict.paymentInvolved ? "Report Financial Fraud / Cybercrime" : "Report Cyber Crime / Women & Child Safety"})
INCIDENT CATEGORY: ${verdict.label}
FIRST CAPTURED: ${new Date(state.items[0].timestamp).toLocaleString()}
APPS / PLATFORMS: ${sources}
ITEMS PRESERVED: ${state.items.length} (SHA-256 chain tip: ${tipHash.slice(0, 20)}…)

SUSPECT IDENTIFIERS:
- UPI IDs: ${ids.upis.join(", ") || "None detected"}
- Phone Numbers: ${ids.phones.join(", ") || "None detected"}
- Handles: ${ids.handles.join(", ") || "None detected"}
- URLs: ${ids.urls.join(", ") || "None detected"}
- Amounts Mentioned: ${ids.amounts.join(", ") || "None detected"}

SUMMARY:
I received threatening/abusive messages matching "${verdict.label}" (${verdict.reasons.join("; ")}). Original chats remain preserved on my device along with a timestamped SHA-256 hash chain generated by Kavach. I request urgent investigation and account/payment action.`;

    $("script1930").textContent = verdict.paymentInvolved
      ? `"Hello, I am calling to report an online ${verdict.label.toLowerCase()} incident with an urgent payment demand (${ids.amounts.join(", ") || "amount pending"}). Suspect UPI ID: ${ids.upis.join(", ") || "not yet entered"}, phone: ${ids.phones.join(", ") || "not yet entered"}. Platform: ${sources}. I have preserved timestamped evidence hashes and am filing on cybercrime.gov.in now."`
      : "No payment demand was detected in this session. If money is later demanded or paid, call 1930 immediately with the suspect's UPI ID, bank details, and transaction reference.";
  }
}

$("btnVerifyChain").addEventListener("click", async () => {
  if (state.items.length === 0) {
    showToast("Capture at least one item first");
    return;
  }
  const result = await verifyHashChain(state.items);
  const badge = $("chainStatus");
  if (result.valid) {
    badge.className = "badge ok";
    badge.textContent = `Verified (${result.count})`;
    showToast("SHA-256 hash chain intact!");
  } else {
    badge.className = "badge critical";
    badge.textContent = `Tampered #${result.brokenAt}`;
    showToast(`Chain mismatch at item #${result.brokenAt}`);
  }
});

$("btnPrintPacket").addEventListener("click", () => window.print());

$("btnClearSession").addEventListener("click", () => {
  if (!confirm("Start a new session? This clears the current timeline from local storage.")) return;
  state.items = [];
  state.recording = false;
  saveState();
  renderEvidenceBanner();
  renderVerdict();
  renderPacket();
  showToast("New empty session ready");
});

$("btnCopyDraft").addEventListener("click", () => copyText($("complaintDraft").textContent, "Complaint draft copied"));
$("btnCopyScript").addEventListener("click", () => copyText($("script1930").textContent, "1930 script copied"));

async function copyText(text, msg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(msg);
  } catch {
    showToast("Copy failed — select and copy manually");
  }
}

// First Hour Guide
function renderGuide() {
  const branch = $("guideBranch").value;
  const steps = GUIDES[branch]?.[currentLang] || GUIDES.sextortion.en;
  if (currentStep >= steps.length) currentStep = 0;
  const step = steps[currentStep];
  $("stepCounter").textContent = `Step ${currentStep + 1} of ${steps.length}`;
  $("stepHeading").textContent = step.title;
  $("stepBody").textContent = step.body;
}

document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".lang-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentLang = btn.dataset.lang;
    renderGuide();
  });
});

$("guideBranch").addEventListener("change", () => {
  currentStep = 0;
  renderGuide();
});

$("btnPrevStep").addEventListener("click", () => {
  const branch = $("guideBranch").value;
  const len = GUIDES[branch][currentLang].length;
  currentStep = (currentStep - 1 + len) % len;
  renderGuide();
});

$("btnNextStep").addEventListener("click", () => {
  const branch = $("guideBranch").value;
  const len = GUIDES[branch][currentLang].length;
  currentStep = (currentStep + 1) % len;
  renderGuide();
});

$("btnSpeakStep").addEventListener("click", () => {
  if (!("speechSynthesis" in window)) {
    showToast("Speech synthesis not supported on this browser");
    return;
  }
  window.speechSynthesis.cancel();
  const utter = new SpeechSynthesisUtterance(`${$("stepHeading").textContent}. ${$("stepBody").textContent}`);
  utter.lang = currentLang === "hi" ? "hi-IN" : currentLang === "te" ? "te-IN" : "en-IN";
  utter.rate = 0.94;
  window.speechSynthesis.speak(utter);
  showToast("Reading step aloud");
});

$("btnRewriteAI").addEventListener("click", async () => {
  const stepText = `${$("stepHeading").textContent}: ${$("stepBody").textContent}`;
  const note = $("aiRewriteNote");
  note.textContent = "Requesting calmer wording via AI Credit API (template only, zero chat data)...";
  try {
    const res = await fetch("/api/rewrite-guidance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        stepText,
        language: currentLang,
        threatType: $("guideBranch").value,
        tone: "calm",
      }),
    });
    const data = await res.json();
    if (data.rewritten) {
      $("stepBody").textContent = data.rewritten;
      note.textContent = data.privacyGuarantee || data.error || "Showing offline template wording.";
    } else {
      note.textContent = data.error || "Using verified offline template wording.";
    }
  } catch {
    note.textContent = "Offline mode: AI server unreachable, keeping verified local template.";
  }
});

// Vault & Quiet Mode
function renderVault() {
  $("trustedName").value = state.trustedName || "";
  $("trustedPhone").value = state.trustedPhone || "";
  $("ackNumber").value = state.ackNumber || "";
  $("vaultStats").textContent =
    `Saved evidence items: ${state.items.length} · Capture status: ${state.recording ? "Active" : "Idle"} · Ack #: ${state.ackNumber || "Not saved yet"}`;
}

$("btnSaveTrusted").addEventListener("click", () => {
  state.trustedName = $("trustedName").value.trim();
  state.trustedPhone = $("trustedPhone").value.trim();
  saveState();
  showToast("Trusted contact saved locally");
});

$("btnAlertTrusted").addEventListener("click", () => {
  const phone = ($("trustedPhone").value || state.trustedPhone || "").trim();
  const body = encodeURIComponent(
    "Hey, I need a quick check-in call when you're free. Nothing wrong to panic about — just want to talk to someone I trust right now."
  );
  if (!phone) {
    showToast("Add a trusted phone number first");
    return;
  }
  window.location.href = `sms:${phone}?body=${body}`;
});

$("btnSaveAck").addEventListener("click", () => {
  state.ackNumber = $("ackNumber").value.trim();
  saveState();
  renderVault();
  showToast("Acknowledgement number saved");
});

const openDecoy = () => $("decoyOverlay").classList.remove("hidden");
const closeDecoy = () => $("decoyOverlay").classList.add("hidden");
$("btnDisguise").addEventListener("click", openDecoy);
$("btnEnterDecoy").addEventListener("click", openDecoy);
$("btnExitDecoy").addEventListener("click", closeDecoy);

// Pre-bunk Simulator
function renderPrebunk() {
  const chat = $("prebunkChat");
  const choices = $("prebunkChoices");
  const fb = $("prebunkFeedback");
  chat.innerHTML = "";
  choices.innerHTML = "";
  fb.textContent = "";

  if (prebunkIdx >= PREBUNK_STEPS.length) {
    const done = document.createElement("div");
    done.className = "bubble coach";
    done.textContent = "Simulation complete! You know the 3 core steps: do not pay, preserve hash-chained evidence, then call 1930 / file before blocking.";
    chat.appendChild(done);
    return;
  }

  for (let i = 0; i <= prebunkIdx; i++) {
    const b = document.createElement("div");
    b.className = "bubble attacker";
    b.textContent = PREBUNK_STEPS[i].msg;
    chat.appendChild(b);
  }

  PREBUNK_STEPS[prebunkIdx].choices.forEach((c) => {
    const btn = document.createElement("button");
    btn.className = "btn secondary sm";
    btn.textContent = c.label;
    btn.addEventListener("click", () => {
      fb.textContent = c.feedback;
      if (c.ok) {
        setTimeout(() => {
          prebunkIdx++;
          renderPrebunk();
        }, 1200);
      }
    });
    choices.appendChild(btn);
  });
}

$("btnRestartPrebunk").addEventListener("click", () => {
  prebunkIdx = 0;
  renderPrebunk();
});

// Leak Lock Local Hashing
$("leakLockFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const buf = await file.arrayBuffer();
  const hash = await sha256Hex(buf);
  const out = $("leakLockResult");
  out.classList.remove("hidden");
  out.textContent = `On-device SHA-256 hash (image NEVER uploaded):\n${hash}`;
  showToast("Local image hash generated");
});

function escapeHtml(str) {
  return str
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// Init
renderEvidenceBanner();
renderVerdict();
renderPacket();
renderGuide();
renderVault();
renderPrebunk();

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
