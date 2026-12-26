export type Status = "pass" | "warn" | "fail";

export type Finding = {
  name: string;
  status: Status;
  detail: string;
  fix?: string;
};

type Headers = Map<string, string[]>;

const SIX_MONTHS = 15_768_000;

/** Reads `curl -sIL` output. With redirects there are several blocks, and only the last one is the page. */
export function parseHeaders(raw: string): Headers {
  let headers: Headers = new Map();
  for (const line of raw.split(/\r?\n/)) {
    if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line.trim())) {
      headers = new Map();
      continue;
    }
    const match = /^\s*([!#$%&'*+.^_`|~\w-]+)\s*:\s*(.*?)\s*$/.exec(line);
    if (!match) continue;
    const name = match[1].toLowerCase();
    headers.set(name, [...(headers.get(name) ?? []), match[2]]);
  }
  return headers;
}

/** A browser enforces every policy it is sent, so each one is kept separate. */
function parsePolicies(values: string[]): Map<string, string[]>[] {
  return values
    .flatMap((value) => value.split(","))
    .filter((policy) => policy.trim())
    .map((policy) => {
      const directives = new Map<string, string[]>();
      for (const part of policy.split(";")) {
        const [name, ...sources] = part.trim().toLowerCase().split(/\s+/);
        // Browsers use the first copy of a repeated directive and ignore the rest.
        if (name && !directives.has(name)) directives.set(name, sources);
      }
      return directives;
    });
}

function checkHsts(headers: Headers): Finding {
  const name = "Strict-Transport-Security";
  const fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains";
  const value = headers.get("strict-transport-security")?.[0];
  if (value === undefined)
    return { name, status: "fail", detail: "Missing. A visitor's first request can be sent over plain HTTP and intercepted.", fix };
  const maxAge = Number(/(?:^|;)\s*max-age\s*=\s*"?(\d+)/i.exec(value)?.[1] ?? 0);
  if (maxAge === 0)
    return { name, status: "fail", detail: "max-age is zero or missing, so browsers do not remember to use HTTPS.", fix };
  if (maxAge < SIX_MONTHS)
    return { name, status: "warn", detail: "Set, but it expires in under six months.", fix };
  return { name, status: "pass", detail: "Browsers will only use HTTPS for this site." };
}

/** Whether one policy, on its own, stops an injected inline script. */
function blocksInlineScript(policy: Map<string, string[]>): boolean {
  const sources = policy.get("script-src") ?? policy.get("default-src");
  if (!sources) return false;
  // A nonce, a hash or strict-dynamic makes browsers ignore 'unsafe-inline'.
  const overridden = sources.some((s) => /^'(nonce-|sha(256|384|512)-|strict-dynamic')/.test(s));
  return overridden || !sources.includes("'unsafe-inline'");
}

function checkCsp(headers: Headers): Finding {
  const name = "Content-Security-Policy";
  const fix = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
  const policies = parsePolicies(headers.get("content-security-policy") ?? []);
  if (policies.length === 0) {
    const reportOnly = headers.has("content-security-policy-report-only");
    return {
      name,
      status: reportOnly ? "warn" : "fail",
      detail: reportOnly
        ? "Report-only. Violations are logged but nothing is blocked."
        : "Missing. If an attacker injects a script, the browser will run it.",
      fix,
    };
  }
  if (!policies.some(blocksInlineScript))
    return { name, status: "warn", detail: "Set, but injected inline scripts can still run. Restrict script-src and drop 'unsafe-inline'.", fix };
  return { name, status: "pass", detail: "Injected inline scripts are blocked." };
}

function checkFraming(headers: Headers): Finding {
  const name = "Clickjacking Protection";
  const fix = "Content-Security-Policy: frame-ancestors 'self'";
  // When frame-ancestors is present, browsers ignore X-Frame-Options.
  const ancestors = parsePolicies(headers.get("content-security-policy") ?? [])
    .map((policy) => policy.get("frame-ancestors"))
    .filter((sources) => sources !== undefined);
  if (ancestors.length > 0) {
    const open = ancestors.every((sources) => sources.some((s) => s === "*" || s === "http:" || s === "https:"));
    return open
      ? { name, status: "fail", detail: "frame-ancestors allows any site to embed this page.", fix }
      : { name, status: "pass", detail: "frame-ancestors controls who can embed this page." };
  }
  const xfo = headers.get("x-frame-options")?.[0];
  if (xfo && /^(deny|sameorigin)$/i.test(xfo))
    return { name, status: "pass", detail: "X-Frame-Options stops other sites embedding this page." };
  return {
    name,
    status: "fail",
    detail: xfo
      ? "X-Frame-Options has a value browsers ignore. Only DENY and SAMEORIGIN work."
      : "Missing. Another site can load this page in a hidden frame and trick people into clicking it.",
    fix,
  };
}

function checkContentType(headers: Headers): Finding {
  const name = "X-Content-Type-Options";
  const value = headers.get("x-content-type-options")?.[0];
  return value?.toLowerCase() === "nosniff"
    ? { name, status: "pass", detail: "Browsers will not guess file types." }
    : {
        name,
        status: "fail",
        detail: "Not set to nosniff. A browser may treat an uploaded file as a script.",
        fix: "X-Content-Type-Options: nosniff",
      };
}

const REFERRER_POLICIES = new Set([
  "no-referrer",
  "no-referrer-when-downgrade",
  "origin",
  "origin-when-cross-origin",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
  "unsafe-url",
]);

function checkReferrer(headers: Headers): Finding {
  const name = "Referrer-Policy";
  const fix = "Referrer-Policy: strict-origin-when-cross-origin";
  // Browsers use the last value they recognise.
  const value = (headers.get("referrer-policy") ?? [])
    .flatMap((v) => v.toLowerCase().split(","))
    .map((v) => v.trim())
    .filter((v) => REFERRER_POLICIES.has(v))
    .at(-1);
  if (!value)
    return { name, status: "warn", detail: "Not set, so each browser applies its own default.", fix };
  if (value === "unsafe-url" || value === "no-referrer-when-downgrade")
    return { name, status: "fail", detail: `${value} sends full page addresses to other sites.`, fix };
  return { name, status: "pass", detail: "Full page addresses are not sent to other sites." };
}

function checkDisclosure(headers: Headers): Finding {
  const name = "Software Disclosure";
  const leaks = ["server", "x-powered-by", "x-aspnet-version"].filter((header) => {
    const values = headers.get(header);
    return values && (header !== "server" || values.some((v) => /\d/.test(v)));
  });
  return leaks.length === 0
    ? { name, status: "pass", detail: "No software versions are advertised." }
    : {
        name,
        status: "warn",
        detail: `Remove or shorten ${leaks.join(", ")}. It tells attackers which known flaws to try.`,
      };
}

/** Returns null when the text holds no headers at all. */
export function checkHeaders(raw: string): Finding[] | null {
  const headers = parseHeaders(raw);
  if (headers.size === 0) return null;
  return [checkHsts, checkCsp, checkFraming, checkContentType, checkReferrer, checkDisclosure].map((check) => check(headers));
}
