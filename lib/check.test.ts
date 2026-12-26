import assert from "node:assert/strict";
import { test } from "node:test";
import { checkHeaders, parseHeaders } from "./check.ts";

const status = (raw: string, name: string) => checkHeaders(raw)?.find((f) => f.name === name)?.status;
const HSTS = "Strict-Transport-Security";
const CSP = "Content-Security-Policy";
const FRAMING = "Clickjacking Protection";

test("a hardened site passes every check", () => {
  const findings = checkHeaders(`HTTP/2 200
strict-transport-security: max-age=31536000
content-security-policy: default-src 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: no-referrer
server: cloudflare`);
  assert.deepEqual(findings?.map((f) => f.status), Array(6).fill("pass"));
});

test("text without headers returns null", () => {
  assert.equal(checkHeaders(""), null);
  assert.equal(checkHeaders("hello"), null);
});

test("only the final response in a redirect chain counts", () => {
  const headers = parseHeaders("HTTP/1.1 301 Moved\r\nX-Old: 1\r\n\r\nHTTP/2 200\r\nX-New: 2\r\n");
  assert.deepEqual([...headers.keys()], ["x-new"]);
});

test("HSTS needs a useful max-age", () => {
  assert.equal(status(`${HSTS}: max-age=0`, HSTS), "fail");
  assert.equal(status(`${HSTS}: includeSubDomains`, HSTS), "fail");
  assert.equal(status(`${HSTS}: max-age=86400`, HSTS), "warn");
  assert.equal(status(`${HSTS}: includeSubDomains; max-age="31536000"`, HSTS), "pass");
});

test("CSP must stop inline scripts", () => {
  assert.equal(status("X-A: 1", CSP), "fail");
  assert.equal(status(`${CSP}-Report-Only: default-src 'self'`, CSP), "warn");
  assert.equal(status(`${CSP}: img-src 'self'`, CSP), "warn");
  assert.equal(status(`${CSP}: script-src 'self' 'unsafe-inline'`, CSP), "warn");
  assert.equal(status(`${CSP}: script-src 'nonce-abc' 'unsafe-inline'`, CSP), "pass");
  assert.equal(status(`${CSP}: img-src 'self'\n${CSP}: script-src 'self'`, CSP), "pass");
});

test("frame-ancestors overrides X-Frame-Options", () => {
  assert.equal(status("X-Frame-Options: SAMEORIGIN", FRAMING), "pass");
  assert.equal(status("X-Frame-Options: ALLOW-FROM https://a.example", FRAMING), "fail");
  assert.equal(status(`${CSP}: frame-ancestors *\nX-Frame-Options: DENY`, FRAMING), "fail");
});

test("the last recognised referrer policy wins", () => {
  assert.equal(status("Referrer-Policy: no-referrer, unsafe-url", "Referrer-Policy"), "fail");
  assert.equal(status("Referrer-Policy: same-origin, made-up", "Referrer-Policy"), "pass");
});

test("server names are fine but versions are not", () => {
  assert.equal(status("Server: nginx", "Software Disclosure"), "pass");
  assert.equal(status("Server: nginx/1.18.0", "Software Disclosure"), "warn");
  assert.equal(status("X-Powered-By: PHP", "Software Disclosure"), "warn");
});
