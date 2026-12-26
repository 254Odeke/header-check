# Header Check

Paste a site's HTTP response headers and see which browser protections are missing, with the line that adds each one.

**Live:** https://254odeke.github.io/header-check/

I set these headers up by hand when I ran the website for the Kenya High Commission in New Delhi. This tool does the checking part.

## What It Checks

| Check | Looks For |
| --- | --- |
| Strict-Transport-Security | A `max-age` of at least six months |
| Content-Security-Policy | A policy that stops injected inline scripts |
| Clickjacking Protection | `frame-ancestors`, or `X-Frame-Options` when it is absent |
| X-Content-Type-Options | `nosniff` |
| Referrer-Policy | A policy that keeps full addresses private |
| Software Disclosure | Version numbers in `Server`, `X-Powered-By` and `X-AspNet-Version` |

## Design Decisions

- **Pasted text, not a URL box.** Browsers block pages from reading another site's headers. Fetching them from a server would need protection against requests to private networks. Pasting `curl` output avoids both, and lets you check sites that are not public.
- **No backend.** The site is a static Next.js export on GitHub Pages.
- **Checks are plain functions.** Everything in [`lib/check.ts`](lib/check.ts) takes text and returns findings, so the tests need no browser.
- **Its own policy.** GitHub Pages cannot send security headers, so [`scripts/csp.mjs`](scripts/csp.mjs) writes a hash-based Content Security Policy into each built page.

## Limits

It checks six headers. It does not test TLS, cookies or whether a CSP's allowed hosts are safe, and it cannot see a CSP set in a `<meta>` tag.

## Run It

Needs Node 24 or later.

```bash
npm install
npm run dev
```

Open http://localhost:3000/header-check. Run the tests with `npm test`.
