# Security

Fieldbook has two deployments with different exposure:

- **The public replay** (GitHub Pages) is static files. It shows one recorded survey and can play it back. It has no server, no API, no accounts, no forms, and it cannot scan anything.
- **The local app** (`make up`) runs on your own machine. The API listens only on the host's loopback address, and the lab it scans lives on a private Docker network that publishes no ports.

Fieldbook is not a hosted scanning service and never will be: it can't verify that whoever types in an address is allowed to scan it (SPEC, D12).

## Checklist

| Check | Status | How |
|---|---|---|
| Force HTTPS | Yes | GitHub Pages serves the replay over HTTPS only. The local API is never exposed to a network: it is published on `127.0.0.1` only. |
| Password hashing | Not applicable | There are no user accounts or stored passwords. |
| Bot protection | Not applicable | The replay has no forms or inputs that reach a server. The API only answers requests whose `Host` is localhost. |
| Session expiration | Not applicable | There are no sessions, cookies or tokens. |
| CSRF protection | Yes | The API sets no cookies and grants no cross-origin access. Every write needs an `X-Fieldbook-Client` header, which a cross-site page cannot attach without a CORS preflight the API refuses. The `Host` check also defeats DNS rebinding. |
| Password reset links | Not applicable | There are no accounts. |
| Limited scope and permissions | Yes | Fieldbook probes only the targets in `config/allowlist.yaml`, read at startup; the API and UI cannot change it. Every name is resolved once and must land inside the listed private address ranges, or it is refused. The lab controller has no Docker access (D16): it can write one file, with one of two fixed lines, which payments-api checks with `nginx -t` before reloading. Lab changes stay off unless `FIELDBOOK_LAB_CHANGES_ENABLED=true`. |
| No sensitive data in logs | Yes | No private keys are collected: scanners record only what a server sends in a handshake (public certificates, offered algorithms). Lab keys are generated locally into `lab/pki/out/`, which is git-ignored. Model prompts are stored only as a hash and length. The public replay shows the lab approver as "the project owner". |
| Billing limits | Yes | The AI analyst is optional and uses your own Anthropic key. Only one paid run can happen at a time, each model call has a token cap and a 5-minute timeout, and every run's cost is shown on the Agent activity page. |
| Backups | Yes, where data matters | Code and the recorded replay live in git. The lab database holds synthetic survey data and is recreated with the lab by design. |

## Treating what servers say as data

Everything Fieldbook reads from servers and standards documents reaches the AI analyst inside an `<untrusted_data>` block, with an instruction to ignore any request found there. The model can only return structured claims, and a validator checks each claim against the evidence before it is shown; anything that fails is shown as rejected, not hidden.

## Supply chain

Container base images are pinned by digest, so a moved tag can't change what runs. Python dependencies are locked in `uv.lock` and web dependencies in `package-lock.json`; CI installs from those lock files.

## Recommendations for anyone running it

- Only list services you own or are authorised to test in `config/allowlist.yaml`.
- Use an Anthropic key with a monthly spending limit set in the Anthropic Console.
- Keep the API on localhost. If you expose it, put it behind HTTPS and add authentication: the read endpoints serve your survey results without one.
- Keep `FIELDBOOK_LAB_CHANGES_ENABLED` unset except against the demonstration lab.

## Reporting a problem

Open a GitHub issue, or for anything sensitive, contact the repository owner through GitHub.
