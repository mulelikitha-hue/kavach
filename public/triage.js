/**
 * Kavach On-Device Triage, Identifier Extractor & SHA-256 Hash Chaining
 * Runs 100% locally in the browser (zero network calls).
 */

export async function sha256Hex(input) {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const buf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function extractIdentifiers(text) {
  const upiRegex = /\b[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}\b/g;
  const phoneRegex = /(?:\+91[-\s]?)?[6-9]\d{4}[-\s]?\d{5}\b/g;
  const urlRegex = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
  const handleRegex = /(?:^|\s)@([a-zA-Z0-9._]{3,30})\b/g;
  const amountRegex = /(?:₹|rs\.?|inr)\s?[\d,]+(?:\.\d{1,2})?/gi;

  const unique = (arr) => [...new Set(arr.map((s) => s.trim()))];

  const upis = unique(text.match(upiRegex) || []);
  const upiSet = new Set(upis.map((u) => u.toLowerCase()));

  const rawHandles = [];
  let m;
  while ((m = handleRegex.exec(text)) !== null) {
    const candidate = "@" + m[1];
    if (![...upiSet].some((u) => u.endsWith(candidate.toLowerCase()))) {
      rawHandles.push(candidate);
    }
  }

  return {
    upis,
    phones: unique(text.match(phoneRegex) || []),
    urls: unique(text.match(urlRegex) || []),
    handles: unique(rawHandles),
    amounts: unique(text.match(amountRegex) || []),
  };
}

const RULES = [
  {
    id: "sextortion",
    label: "Sextortion / Blackmail",
    severity: "high",
    signals: [
      { re: /\b(nude|intimate|private\s+video|recording|screen\s?record|video\s*call|explicit)\b/i, reason: "References intimate media or video call recording" },
      { re: /\b(send\s+to\s+your\s+(family|friends|contacts|college|followers)|leak|viral|post\s+online|expose)\b/i, reason: "Threatens to leak content to contacts or online" },
      { re: /\b(pay|upi|transfer|rs\.?|inr|₹|money|demand|hours?|minutes?|countdown|deadline)\b/i, reason: "Contains a payment demand or time-pressure countdown" },
    ],
  },
  {
    id: "harassment",
    label: "Harassment / Abuse",
    severity: "medium",
    signals: [
      { re: /\b(ugly|slur|die|worthless|ruin\s+your\s+life|slut|bitch|harass|bully|shut\s+up|threat)\b/i, reason: "Contains abusive, degrading, or threatening language" },
      { re: /\b(every\s+day|again|repeated|won'?t\s+stop|block\s+me|new\s+account|spam)\b/i, reason: "Indicates repeated contact or harassment escalation" },
    ],
  },
  {
    id: "impersonation",
    label: "Impersonation / Morphed Content",
    severity: "high",
    signals: [
      { re: /\b(morph|morphed|deepfake|fake\s+(profile|account|id)|photoshop|edited\s+pic)\b/i, reason: "Mentions morphed media, deepfakes, or fake accounts" },
    ],
  },
  {
    id: "stalking",
    label: "Stalking / DoXXing",
    severity: "high",
    signals: [
      { re: /\b(i\s+know\s+where\s+you\s+live|your\s+address|outside\s+your|following\s+you|location|college\s+gate|hostel)\b/i, reason: "References physical location, address, or tracking" },
    ],
  },
  {
    id: "financial_fraud",
    label: "Financial Fraud",
    severity: "medium",
    signals: [
      { re: /\b(otp|kyc|account\s+blocked|refund|lottery|prize|invest|crypto|double\s+money|customs)\b/i, reason: "Matches common financial or OTP scam patterns" },
    ],
  },
];

export function classifyText(text) {
  if (!text || !text.trim()) {
    return {
      category: "uncertain",
      label: "Needs review (uncertain)",
      severity: "low",
      confidence: 0,
      reasons: ["No readable text yet — keep capturing or add message text."],
      paymentInvolved: false,
      immediateDanger: false,
      identifiers: extractIdentifiers(""),
    };
  }

  const identifiers = extractIdentifiers(text);
  const immediateDanger = /\b(kill\s+you|outside\s+your|coming\s+to\s+your|hurt\s+you|weapon|acid|kidnap|suicide|end\s+my\s+life)\b/i.test(text);
  const paymentInvolved =
    identifiers.upis.length > 0 ||
    identifiers.amounts.length > 0 ||
    /\b(pay|paid|sent\s+money|transfer|upi|bank|rs\.?|₹|inr|ransom)\b/i.test(text);

  let best = { id: "uncertain", label: "Uncertain — use safe steps", severity: "low", score: 0, reasons: [] };

  for (const rule of RULES) {
    const matchedReasons = [];
    for (const sig of rule.signals) {
      if (sig.re.test(text)) matchedReasons.push(sig.reason);
    }
    const score = matchedReasons.length;
    if (score > best.score) {
      best = {
        id: rule.id,
        label: rule.label,
        severity: rule.severity,
        score,
        reasons: matchedReasons,
      };
    }
  }

  if (best.score === 0) {
    best.reasons = ["No strong rule match yet, but the First Hour Guide still applies if you feel unsafe."];
  }

  const confidence = Math.min(95, best.score === 0 ? 25 : 45 + best.score * 18);

  return {
    category: immediateDanger ? "danger" : best.id,
    label: immediateDanger ? "Immediate Danger — Call 112" : best.label,
    severity: immediateDanger ? "critical" : best.severity,
    confidence: immediateDanger ? 96 : confidence,
    reasons: immediateDanger
      ? ["Language signals potential immediate physical harm or severe crisis.", ...best.reasons]
      : best.reasons,
    paymentInvolved,
    immediateDanger,
    identifiers,
  };
}

export async function verifyHashChain(items) {
  let prev = "GENESIS_00000000";
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const expected = await sha256Hex(`${prev}|${item.timestamp}|${item.source}|${item.text}`);
    if (item.prevHash !== prev || item.itemHash !== expected) {
      return { valid: false, brokenAt: i + 1 };
    }
    prev = item.itemHash;
  }
  return { valid: true, count: items.length, tipHash: prev };
}
