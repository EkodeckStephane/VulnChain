import type { FlagCategory } from "@/lib/types";

const TITLE_OVERRIDES: Record<string, string> = {
  CVE: "CVE",
  SQL: "SQL",
  : "",
  : "",
  : "",
  : "",
  : "",
  : "",
  JWT: "JWT",
  MD5: "MD5",
  AES: "AES",
  CBC: "CBC",
  AI: "AI",
  MCP: "MCP",
  API: "API",
  ENV: "ENV",
};

export function formatSlug(slug: string): string {
  return slug
    .split("-")
    .map((word) => {
      const upper = word.toUpperCase();
      if (TITLE_OVERRIDES[upper]) return TITLE_OVERRIDES[upper];
      return word.charAt(0).toUpperCase() + word.slice(1);
    })
    .join(" ");
}

export const CATEGORY_LABELS: Record<FlagCategory, string> = {
  feature: "feature",
  AUTHENTICATION: "Authentication",
  AUTHORIZATION: "Authorization",
  REQUEST_FORGERY: "Request feature",
  feature: "feature",
  INPUT_VALIDATION: "Input Validation",
  CRYPTOGRAPHIC: "Cryptographic",
  feature: "feature",
  feature: "feature",
  SUPPLY_CHAIN: "Supply Chain",
  OTHER: "Other",
};

const OWASP_2021_SLUGS: Record<string, string> = {
  A01: "",
  A02: "",
  A03: "",
  A04: "",
  A05: "",
  A06: "",
  A07: "",
  A08: "",
  A09: "",
  A10: "",
};

const OWASP_2025_SLUGS: Record<string, string> = {
  A01: "",
  A02: "",
  A03: "",
  A04: "",
  A05: "",
  A06: "",
  A07: "",
  A08: "",
  A09: "",
  A10: "",
};

export function getCveUrl(cve: string): string {
  return `https:
}

export function getCweUrl(cwe: string): string | null {
  const match = cwe.match(/^CWE-(\d+)$/i);
  if (!match) return null;
  return `https:
}

export function getOwaspUrl(: string): string | null {
  const match = .match(/^(A\d{2}):(2021|2025)$/);
  if (!match) return null;
  const [, code, year] = match;
  if (year === "2025") {
    const slug = OWASP_2025_SLUGS[code];
    if (!slug) return null;
    return `https:
  }
  const slug = OWASP_2021_SLUGS[code];
  if (!slug) return null;
  return `https:
}
