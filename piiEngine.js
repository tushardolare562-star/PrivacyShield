/**
 * PrivacyShield PII Detection & Sanitization Engine
 * Runs 100% locally in the browser with zero external requests.
 */
(function (globalScope) {
  "use strict";

  const PII_TYPES = {
    CREDIT_CARD: { id: "CREDIT_CARD", label: "Credit Card", priority: 1 },
    EMAIL: { id: "EMAIL", label: "Email", priority: 2 },
    IPV6: { id: "IPV6", label: "IPv6", priority: 3 },
    IPV4: { id: "IPV4", label: "IPv4", priority: 4 },
    PAN: { id: "PAN", label: "Indian PAN", priority: 5 },
    AADHAAR: { id: "AADHAAR", label: "Aadhaar", priority: 6 },
    PHONE: { id: "PHONE", label: "Phone", priority: 7 },
  };

  /**
   * Standard Luhn checksum validation for 13 to 19 digit card numbers.
   */
  function isValidLuhn(rawValue) {
    const digits = rawValue.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    // Reject all-zero or identical-digit sequences like 0000000000000000
    if (/^(\d)\1+$/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = Number(digits[i]);
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * Validate IPv6 syntax (full 8-group or :: compressed, avoiding plain timestamps).
   */
  function isValidIPv6(candidate) {
    if (!candidate || typeof candidate !== "string") return false;
    // Strip optional zone ID like %eth0
    const clean = candidate.split("%")[0];
    if (clean.includes(":::")) return false;

    const doubleColonParts = clean.split("::");
    if (doubleColonParts.length > 2) return false;

    const hexGroup = /^[0-9a-fA-F]{1,4}$/;
    if (doubleColonParts.length === 2) {
      const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
      const right = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
      const totalGroups = left.length + right.length;
      if (totalGroups > 7) return false;
      return left.every((g) => hexGroup.test(g)) && right.every((g) => hexGroup.test(g));
    }

    const groups = clean.split(":");
    return groups.length === 8 && groups.every((g) => hexGroup.test(g));
  }

  /**
   * Detect all enabled PII matches in plain text, resolving overlaps by priority.
   */
  function detectPII(text, enabledTypes) {
    if (!text) return [];
    const active = enabledTypes || Object.keys(PII_TYPES);
    const activeSet = new Set(active);
    const candidates = [];

    const addMatches = (type, regex, ruleLabel, validator) => {
      if (!activeSet.has(type)) return;
      const flags = regex.flags.includes("g") ? regex.flags : regex.flags + "g";
      const re = new RegExp(regex.source, flags);
      let match;
      while ((match = re.exec(text)) !== null) {
        const value = match[0];
        const start = match.index;
        const end = start + value.length;
        if (!validator || validator(value, text, start, end)) {
          candidates.push({
            type,
            label: PII_TYPES[type].label,
            priority: PII_TYPES[type].priority,
            rule: ruleLabel,
            value,
            start,
            end,
          });
        }
        if (value.length === 0) re.lastIndex++;
      }
    };

    // 1. Credit Cards (13-19 digits with spaces/hyphens, Luhn validated)
    addMatches(
      "CREDIT_CARD",
      /(?<!\d)(?:\d{4}[ -]?){3}\d{1,7}(?!\d)|(?<!\d)\d{13,19}(?!\d)/,
      "Luhn Check Passed",
      (val) => isValidLuhn(val)
    );

    // 2. Email addresses
    addMatches(
      "EMAIL",
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
      "RFC Email Pattern"
    );

    // 3. IPv6 addresses (full or compressed)
    addMatches(
      "IPV6",
      /(?<![:\w])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9_.-]+)?(?![:\w])/,
      "IPv6 Hex Format",
      (val) => isValidIPv6(val)
    );

    // 4. IPv4 addresses (0-255 octets)
    addMatches(
      "IPV4",
      /(?<!\d\.)\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b(?!\.\d)/,
      "IPv4 Octet Range"
    );

    // 5. Indian PAN (5 uppercase letters + 4 digits + 1 uppercase letter)
    addMatches(
      "PAN",
      /\b[A-Z]{5}[0-9]{4}[A-Z]\b/,
      "Indian PAN Format"
    );

    // 6. Indian Aadhaar (4-4-4 grouped 12 digits, or unspaced 12 digits starting 2-9)
    addMatches(
      "AADHAAR",
      /(?<!\d)(?<!\d[ -])(?:\d{4}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})(?![ -]?\d)/,
      "12-Digit Aadhaar Format"
    );

    // 7. Phone numbers (international +country, parenthesized, grouped 10-digit, or Indian 6-9xxxxxxxxx)
    addMatches(
      "PHONE",
      /(?<!\w)(?<!\d[ -])(?:\+\d{1,3}[\s.-]?(?:\(\d{2,4}\)|\d{2,5})(?:[\s.-]?\d{2,5}){1,4}|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\d{3}[\s-]\d{3}[\s-]\d{4}|\d{5}[\s-]\d{5}|[6-9]\d{9})(?![ -]?\d)/,
      "Phone Format (10-15 digits)",
      (val, fullText, start) => {
        // Avoid matching trailing part of a hyphenated date like 2026-11-27
        if (/^\d{4}-\d{2}-\d{2}$/.test(val)) return false;
        // Avoid matching immediately after '+' if inner group matched without '+'
        if (start > 0 && fullText[start - 1] === "+") return false;
        const digits = val.replace(/\D/g, "");
        return digits.length >= 10 && digits.length <= 15;
      }
    );

    // Resolve overlapping ranges: higher priority (lower number) wins, then earlier start
    candidates.sort((a, b) => a.priority - b.priority || a.start - b.start || b.end - a.end);

    const accepted = [];
    for (const item of candidates) {
      const overlaps = accepted.some(
        (existing) => item.start < existing.end && item.end > existing.start
      );
      if (!overlaps) {
        accepted.push(item);
      }
    }

    // Sort left-to-right for clean text replacement and highlighting
    accepted.sort((a, b) => a.start - b.start);
    return accepted;
  }

  /**
   * Apply the chosen sanitization mode to a single detected PII value.
   */
  function maskValue(match, mode, pseudonymState) {
    const val = match.value;

    if (mode === "full") {
      return "*".repeat(val.length);
    }

    if (mode === "partial") {
      switch (match.type) {
        case "EMAIL": {
          const atIdx = val.indexOf("@");
          const local = val.slice(0, atIdx);
          const domain = val.slice(atIdx);
          const visiblePrefix = local.length > 2 ? local.slice(0, 2) : local.slice(0, 1);
          const hiddenCount = Math.max(2, local.length - visiblePrefix.length);
          return `${visiblePrefix}${"*".repeat(hiddenCount)}${domain}`;
        }
        case "PHONE": {
          const digits = val.replace(/\D/g, "");
          const last4 = digits.slice(-4);
          return `${"*".repeat(Math.max(4, digits.length - 4))}${last4}`;
        }
        case "IPV4": {
          const parts = val.split(".");
          return `${parts[0]}.${parts[1]}.***.***`;
        }
        case "IPV6": {
          const parts = val.split(":");
          const prefix = parts.slice(0, 2).join(":");
          return `${prefix}:****:****`;
        }
        case "PAN": {
          return `${val.slice(0, 2)}*****${val.slice(7)}`;
        }
        case "AADHAAR": {
          const digits = val.replace(/\D/g, "");
          return `XXXX XXXX ${digits.slice(-4)}`;
        }
        case "CREDIT_CARD": {
          const digits = val.replace(/\D/g, "");
          return `**** **** **** ${digits.slice(-4)}`;
        }
        default:
          return "*".repeat(val.length);
      }
    }

    if (mode === "pseudonym") {
      const normalized =
        match.type === "EMAIL"
          ? val.toLowerCase()
          : match.type === "CREDIT_CARD" || match.type === "AADHAAR" || match.type === "PHONE"
          ? val.replace(/\D/g, "")
          : val;
      const key = `${match.type}::${normalized}`;

      if (!pseudonymState.map.has(key)) {
        const nextNum = (pseudonymState.counters[match.type] || 0) + 1;
        pseudonymState.counters[match.type] = nextNum;
        const shortType = match.type === "CREDIT_CARD" ? "CARD" : match.type;
        const token = `[${shortType}_${String(nextNum).padStart(2, "0")}]`;
        pseudonymState.map.set(key, {
          type: match.type,
          label: match.label,
          original: val,
          token,
        });
      }
      return pseudonymState.map.get(key).token;
    }

    return val;
  }

  /**
   * Create a fresh pseudonymization mapping state.
   */
  function createPseudonymState() {
    return {
      map: new Map(),
      counters: {},
    };
  }

  /**
   * Sanitize plain text and return output, match details, and counts.
   */
  function sanitizeText(text, options = {}) {
    const mode = options.mode || "partial";
    const enabledTypes = options.enabledTypes || Object.keys(PII_TYPES);
    const pseudonymState = options.pseudonymState || createPseudonymState();

    const matches = detectPII(text, enabledTypes);
    let cursor = 0;
    let output = "";
    const auditEntries = [];
    const counts = {};

    for (const typeKey of Object.keys(PII_TYPES)) {
      counts[typeKey] = 0;
    }

    for (const match of matches) {
      output += text.slice(cursor, match.start);
      const sanitized = maskValue(match, mode, pseudonymState);
      output += sanitized;
      cursor = match.end;

      counts[match.type] = (counts[match.type] || 0) + 1;
      auditEntries.push({
        type: match.type,
        label: match.label,
        rule: match.rule,
        original: match.value,
        sanitized,
        start: match.start,
        end: match.end,
      });
    }
    output += text.slice(cursor);

    return {
      sanitizedText: output,
      matches,
      auditEntries,
      counts,
      totalCount: matches.length,
      pseudonyms: Array.from(pseudonymState.map.values()),
    };
  }

  /**
   * RFC-4180 style CSV parser supporting quoted commas, escaped quotes, and CRLF/LF.
   */
  function parseCSV(csvText) {
    const rows = [];
    let currentRow = [];
    let currentField = "";
    let inQuotes = false;

    for (let i = 0; i < csvText.length; i++) {
      const ch = csvText[i];
      const next = csvText[i + 1];

      if (inQuotes) {
        if (ch === '"' && next === '"') {
          currentField += '"';
          i++;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          currentField += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        currentRow.push(currentField);
        currentField = "";
      } else if (ch === "\r" && next === "\n") {
        currentRow.push(currentField);
        rows.push(currentRow);
        currentRow = [];
        currentField = "";
        i++;
      } else if (ch === "\n" || ch === "\r") {
        currentRow.push(currentField);
        rows.push(currentRow);
        currentRow = [];
        currentField = "";
      } else {
        currentField += ch;
      }
    }

    if (currentField.length > 0 || currentRow.length > 0) {
      currentRow.push(currentField);
      rows.push(currentRow);
    }

    return rows;
  }

  /**
   * Serialize 2D array back into valid CSV text.
   */
  function serializeCSV(rows) {
    return rows
      .map((row) =>
        row
          .map((cell) => {
            const str = String(cell ?? "");
            if (/[",\r\n]/.test(str)) {
              return `"${str.replace(/"/g, '""')}"`;
            }
            return str;
          })
          .join(",")
      )
      .join("\n");
  }

  /**
   * Sanitize CSV cell-by-cell while preserving consistent pseudonyms across all rows.
   */
  function sanitizeCSV(csvText, options = {}) {
    const mode = options.mode || "partial";
    const enabledTypes = options.enabledTypes || Object.keys(PII_TYPES);
    const pseudonymState = options.pseudonymState || createPseudonymState();

    const rows = parseCSV(csvText);
    const sanitizedRows = [];
    const auditEntries = [];
    const counts = {};
    for (const typeKey of Object.keys(PII_TYPES)) {
      counts[typeKey] = 0;
    }

    let totalCount = 0;
    rows.forEach((row, rowIndex) => {
      const newRow = [];
      row.forEach((cell, colIndex) => {
        const res = sanitizeText(cell, { mode, enabledTypes, pseudonymState });
        newRow.push(res.sanitizedText);
        totalCount += res.totalCount;
        for (const [k, v] of Object.entries(res.counts)) {
          counts[k] = (counts[k] || 0) + v;
        }
        res.auditEntries.forEach((entry) => {
          auditEntries.push({
            ...entry,
            location: `Row ${rowIndex + 1}, Col ${colIndex + 1}`,
          });
        });
      });
      sanitizedRows.push(newRow);
    });

    return {
      sanitizedText: serializeCSV(sanitizedRows),
      rows,
      sanitizedRows,
      auditEntries,
      counts,
      totalCount,
      pseudonyms: Array.from(pseudonymState.map.values()),
    };
  }

  globalScope.PrivacyShieldEngine = {
    PII_TYPES,
    isValidLuhn,
    isValidIPv6,
    detectPII,
    createPseudonymState,
    sanitizeText,
    parseCSV,
    serializeCSV,
    sanitizeCSV,
  };
})(window);
