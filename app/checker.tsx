"use client";

import { useState } from "react";
import { checkHeaders, type Status } from "../lib/check.ts";

const EXAMPLE = `HTTP/2 200
server: Apache/2.4.41 (Ubuntu)
content-type: text/html; charset=UTF-8
strict-transport-security: max-age=86400
x-frame-options: SAMEORIGIN
content-security-policy: script-src 'self' 'unsafe-inline'`;

const LABEL: Record<Status, string> = { pass: "Pass", warn: "Improve", fail: "Missing or Unsafe" };

export default function Checker() {
  const [raw, setRaw] = useState(EXAMPLE);
  const findings = checkHeaders(raw);
  const passed = findings?.filter((f) => f.status === "pass").length;

  return (
    <div className="checker">
      <section>
        <label htmlFor="headers">Response Headers</label>
        <textarea id="headers" value={raw} onChange={(e) => setRaw(e.target.value)} spellCheck={false} rows={14} />
        <p className="hint">
          An example is loaded. To get your own, run <code>curl -sIL https://example.com</code>
        </p>
        <button type="button" onClick={() => setRaw("")}>
          Clear
        </button>
      </section>

      <section aria-labelledby="result">
        <h2 id="result" aria-live="polite">
          {findings ? `${passed} of ${findings.length} Checks Passed` : "No Headers Found Yet"}
        </h2>
        {findings ? (
          <ul>
            {findings.map((f) => (
              <li key={f.name}>
                <h3>{f.name}</h3>
                <span className={f.status}>{LABEL[f.status]}</span>
                <p>{f.detail}</p>
                {f.fix && <code>{f.fix}</code>}
              </li>
            ))}
          </ul>
        ) : (
          <p>Each header goes on its own line, like &ldquo;Name: value&rdquo;.</p>
        )}
      </section>
    </div>
  );
}
