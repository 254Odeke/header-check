// GitHub Pages cannot send security headers, so each built page carries its policy in a <meta> tag.
// Next.js writes some scripts inline. Each one is allowed by its hash, so an injected script will not run.
import { createHash } from "node:crypto";
import { globSync, readFileSync, writeFileSync } from "node:fs";

const CHARSET = '<meta charSet="utf-8"/>';

for (const file of globSync("out/**/*.html")) {
  const html = readFileSync(file, "utf8");
  if (html.split(CHARSET).length !== 2) throw new Error(`${file}: expected one charset tag`);
  if (/<style[\s>]|<[^>]+\son[a-z]+=|<iframe|javascript:/i.test(html.replace(/<script[\s\S]*?<\/script>/g, "")))
    throw new Error(`${file}: contains markup that the policy blocks`);

  const hashes = [...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(
    ([, code]) => `'sha256-${createHash("sha256").update(code).digest("base64")}'`,
  );
  const policy = [
    "default-src 'none'",
    `script-src 'self' ${[...new Set(hashes)].join(" ")}`,
    "style-src 'self'",
    "style-src-attr 'unsafe-inline'",
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
  const tags = `<meta http-equiv="Content-Security-Policy" content="${policy}"/><meta name="referrer" content="strict-origin-when-cross-origin"/>`;
  writeFileSync(file, html.replace(CHARSET, () => CHARSET + tags));
  console.log(`${file}: ${hashes.length} inline scripts allowed by hash`);
}
