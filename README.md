# 🔬 Fieldbook: Know Your Cryptography Before the Quantum Deadline

A cryptographic field survey for post-quantum migration. Fieldbook shakes hands with every service you list, records exactly which cryptography each one negotiates, ranks what to change first, explains every recommendation with evidence it can show you, and then makes one real change in a lab to check what actually happens.

**[▶️ Watch a recorded survey play back in your browser](https://phishnchips007.github.io/fieldbook/)**, no setup needed.

<p align="center">
  <img src="docs/images/survey.gif" alt="A recorded survey playing back: eight lab services are probed one by one, each ending as done, unsupported or unreachable, with its probe count" width="640">
</p>

---

## 🎯 Why I Built This

Everyone is told to "get ready for post-quantum", and NIST has put dates on it: it [will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow it after 2035](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). The first step of any migration is a question that turns out to be surprisingly hard to answer: **which cryptography are we actually running, and where?**

Config files and documentation say what was *intended*. What matters is what a server *negotiates* when a client connects, and that differs by function: a service can already use a hybrid post-quantum key exchange while its certificate is still RSA. So Fieldbook looks at real handshakes, one function at a time, and keeps the raw output as proof.

The rule I carried over from [Spectra](https://github.com/phishnchips007/spectra) and [KubeRAG](https://github.com/phishnchips007/kuberag) is that **a confident wrong answer is worse than no answer**. A service Fieldbook couldn't observe is marked *unknown*, never counted as a pass. Every sentence in a migration plan is checked against the evidence before it is shown. And a recommendation isn't "done" until the change has been made in a lab and measured.

---

## 🏗️ Architecture

![Fieldbook architecture: scanners probe an allowlisted lab, findings are classified, prioritised and explained, stored in Postgres, shown in a React app, verified with a lab change, exported, and replayed on GitHub Pages](docs/images/architecture.svg)

**How a survey works:**

1. **Scan.** Real TLS and SSH handshakes against the services in `config/allowlist.yaml`, and nothing else. Each name must resolve inside a private address range, or it is refused. The raw handshake output is stored with a SHA-256 hash.
2. **Classify.** Each function is judged separately: key exchange, certificate key, certificate signature, server authentication and bulk cipher. Each comes out as post-quantum, hybrid, quantum-vulnerable, symmetric, unsupported or unknown.
3. **Prioritise.** Rules combine what was observed with what you declare (how exposed, how sensitive, how long data must stay secret) into two separate lanes. *Harvest now, decrypt later*: traffic recorded today could be read once a large quantum computer exists, so key exchange for long-lived secrets goes first. *Authentication*: certificates and signatures, which take longer to change.
4. **Explain.** A deterministic baseline writes the plan from rules and templates, with no AI. An optional AI analyst (Claude, run as a LangGraph pipeline) writes a richer one. Either way, a validator checks every sentence against the evidence and the cited standards, and rejected sentences are shown, not hidden.
5. **Change and verify.** With a named approval, the lab switches payments-api to hybrid key exchange, rescans it with the same scanner, tries five different clients, benchmarks the handshake, lists what is still classical, and can roll it back.
6. **Export.** A Markdown summary, the JSON inventory, a CycloneDX 1.6 CBOM (a standard "bill of materials" for cryptography), and an evidence bundle anyone can check against its hashes.

---

## ✨ The Finished Product

### The survey

The demonstration lab has eight services, each built to show a different case: hybrid key exchange, classical, an SSH host, a server that only speaks old TLS, and one that doesn't resolve. The headline counts what was *observed*, and the two that couldn't be assessed are shown as exactly that.

<p align="center">
  <img src="docs/images/overview.png" alt="The overview: 6 of 6 services still sign with classical keys, with counts per function and a core sample for each service" width="760">
</p>

**Measured against the lab's answer key:** 42 of 42 fields match, with **0 wrong**: 32 identified exactly. The other 10 are fields the answer key expects to be unobservable, and Fieldbook reported them as unknown rather than counting them as a pass.

### A plan where every sentence is checked

<p align="center">
  <img src="docs/images/migration.png" alt="The migration plan in two lanes, with facts, inferences, recommendations and uncertainties, each linked to evidence and quoted standards" width="760">
</p>

I tested the analyst against 8 hand-labelled scenarios, 3 runs each (about $2.22 for all 24):

| | Correct | Correct abstention | Citation validity | Rejected on first draft |
|---|---|---|---|---|
| Baseline (rules, no AI) | 7/8 | 6/6 | 100% | 0% |
| **AI analyst** | **24/24** | **18/18** | **100%** | 4.3% (all but one fixed by one repair) |

It ignored an instruction planted in a certificate name in 6 of 6 runs, and when the evidence conflicts it says what the evidence can't tell. The first run had a real weakness: it recommended changes for services it could never observe. That was fixed with a validator rule and an instruction, and every change between runs is disclosed in [the evaluation write-up](docs/evaluation.md).

I also measured a "team" version, one AI worker per service running in parallel. It was faster (38 s vs 100 s) but cost 2.3 times as much for the same accuracy, so I dropped it and kept the evidence.

### One real change, measured

<p align="center">
  <img src="docs/images/lab.png" alt="The verification lab: X25519 to X25519MLKEM768 on payments-api, approved, rolled back, with the original, proposed and observed lines" width="760">
</p>

Switching payments-api from `X25519` to the hybrid `X25519MLKEM768`:

- **It verified every time.** The survey's own scanner negotiated the hybrid group after the change, and the classical one again after rollback. A deliberately broken config was refused by `nginx -t`, and the server kept running.
- **Old clients keep working.** OpenSSL 3.5, Go, Python and curl moved to hybrid. OpenSSL 3.0, which has no ML-KEM, quietly fell back to X25519.
- **The cost is bytes, not time.** Each handshake reads 1,088 more bytes (the ML-KEM ciphertext). Timing differences stayed within this laptop's run-to-run noise, landing on both sides of zero across runs, and the page says so instead of picking the flattering run.
- **What's still classical is listed.** The certificate is still RSA, and so is the CA that signs it.

---

## 🛡️ Built to Be Trusted

- **It only scans what you list.** The allowlist is read from a file at startup. The API and UI can't change it, and every target must resolve to a private address.
- **It never collects private keys.** Scanners record only what a server sends to anyone who connects: public certificates and the algorithms it offers.
- **Unknown is never a pass.** A service that can't be observed is reported as unknown, gets no assets in the CBOM, and says why.
- **Every sentence is checked.** The validator rejects claims the evidence doesn't support and citations to passages the model wasn't given. Server output reaches the model fenced off as untrusted data.
- **The lab can't take over your machine.** The lab controller has no Docker access. It can write one file, with one of two fixed lines, and the server checks it before reloading.
- **Nothing changes without a person.** Lab changes are off by default, need a named approval, and can be rolled back.
- **It stays on your machine.** The API answers only on localhost and rejects cross-site requests. There is no hosted scanning service, because it couldn't verify who is allowed to scan what.

More detail in [SECURITY.md](SECURITY.md).

---

## 🛠️ Tech Stack

| Tool | Purpose |
|------|---------|
| Python + uv | Scanners, classifier, rules, evaluation harness and tests |
| OpenSSL 3.5 + OpenSSH | Real TLS and SSH handshakes, including the hybrid ML-KEM groups |
| Docker Compose | The demonstration lab: nginx, Go and OpenSSH services with a test-only CA |
| FastAPI | API with a live event stream to the browser |
| Postgres | Surveys, hashed evidence, the event log, and full-text search over the standards |
| LangGraph + Claude (Opus 5.5) | The optional AI analyst: retrieve, write, repair once, report |
| React + TypeScript + Tailwind | The app, with React Flow for the topology map |
| CycloneDX | Standard CBOM export, checked against the official 1.6 schema |
| Playwright | Browser tests of every page, at desktop and phone width |
| GitHub Actions + Pages | Tests on every push, and publishing the replay |

---

## ▶️ Try It

**Watch it, no setup:** [phishnchips007.github.io/fieldbook](https://phishnchips007.github.io/fieldbook/) plays back a recorded survey, analyst run and lab change.

**Run it locally** with Docker, [uv](https://docs.astral.sh/uv/) and Node:

```bash
uv sync && uv run pytest     # the full test suite, no API key needed
make up                      # lab + API + database + app at http://localhost:8000
make scan && make eval       # survey the lab from the command line, then grade it
```

**Try the lab change** (it only ever touches the lab's payments-api):

```bash
FIELDBOOK_LAB_CHANGES_ENABLED=true make up
```

**Run the AI analyst** with your own key (`ANTHROPIC_API_KEY` in `.env`, about $0.40 a run), from the Migration page, or re-score it for free from the saved recordings:

```bash
make eval-recommendation ARGS="--analyst --runs 3"
```

`make down` stops everything.

**Go deeper:** [the evaluation write-up](docs/evaluation.md) · [the spec and every decision](docs/SPEC.md) · [the research behind it](docs/research.md)

---

## 💡 Key Concepts Demonstrated

- **Post-quantum migration:** hybrid key exchange (X25519MLKEM768), ML-KEM and ML-DSA, and why key exchange and signatures are separate problems with separate deadlines
- **Evidence-first discovery:** real handshakes over configuration, raw output kept with hashes, and "unknown" kept distinct from "safe"
- **AI with guardrails:** structured claims, a validator in code, one repair, and abstention when the evidence isn't there
- **Evaluation:** hand-labelled scenarios, a deterministic baseline to beat, repeated runs, and disclosed changes between runs
- **Architecture decisions on evidence:** a multi-agent design measured against a single call, and dropped
- **Change management:** proposal, named approval, verification by rescan, benchmark, and rollback
- **Least privilege:** a lab controller with no Docker socket, an allowlist the app can't change, an API pinned to localhost
- **Standards and supply chain:** CycloneDX CBOM export, images pinned by digest, lock files in CI

---

## 📄 License

MIT. See [LICENSE](LICENSE). Quoted standards passages belong to their publishers (NIST, IETF, OpenSSL, OpenSSH) and are shown with links to the originals.
