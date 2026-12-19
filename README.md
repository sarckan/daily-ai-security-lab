# daily-ai-security-lab

A new small **AI / Python / Security** project every day, by Sarkhan Rustamov (PhD candidate, Formal Verification & AI Security, Warsaw University of Technology).

Each project lives in its own folder under [`projects/`](projects/) with source code, pytest tests and a README explaining what it does, why it matters and how to run it. All security projects are defensive and educational.

## Projects

| # | Date | Project | Category | Description |
|---|---|---|---|---|
| 001 | 2026-11-19 | [Prompt-Injection Detector](projects/001-prompt-injection-detector/) | AI Security | Explainable rule-based scanner that scores untrusted text for prompt-injection signals before it reaches an LLM. |
| 002 | 2026-11-19 | [Secret Leak Scanner](projects/002-secret-leak-scanner/) | Security | Finds hard-coded keys, tokens and passwords in files using signature rules plus Shannon entropy, with redacted output and CI exit codes. |
| 003 | 2026-11-20 | [Phishing URL Classifier](projects/003-phishing-url-classifier/) | AI/ML | From-scratch, explainable logistic regression that scores URLs for phishing from 11 lexical features and lists the top reasons for each verdict. |
| 004 | 2026-11-21 | [Firewall Rule Auditor](projects/004-firewall-rule-auditor/) | Security | Models first-match firewall rules as boxes in packet space and proves which rules are shadowed, redundant or conflicting, with CI-friendly exit codes. |
| 005 | 2026-11-22 | [Dependency Pin Auditor](projects/005-dependency-pin-auditor/) | Python Tooling | Offline requirements.txt auditor that flags unpinned and loose versions, typosquat look-alikes, mutable git refs, HTTP indexes and missing hashes, with a 0-100 supply-chain score. |
| 006 | 2026-11-23 | [Login Anomaly Detector](projects/006-login-anomaly-detector/) | AI/ML | Learns each user's normal login networks and hours online, then scores events for account-takeover signals (new subnet, odd hour, failure bursts, success after failures, password spray) with plain-English reasons. |
| 007 | 2026-11-24 | [JWT Hygiene Auditor](projects/007-jwt-hygiene-auditor/) | Security | Decodes JWTs without trusting them and flags alg:none, weak or bad HMAC secrets, missing/expired/overlong lifetimes, remote key headers and secrets in the payload, with a 0-100 risk score. |
| 008 | 2026-11-25 | [Dockerfile Hardening Linter](projects/008-dockerfile-hardening-linter/) | Python Tooling | Offline Dockerfile linter that flags root users, floating :latest images, curl-pipe-shell installers, disabled TLS checks, secrets in ENV/ARG and more, with line numbers and a 0-100 risk score. |
| 009 | 2026-11-26 | [System Prompt Leak Detector](projects/009-system-prompt-leak-detector/) | AI/ML | Scores chatbot responses for system-prompt leakage using canary tokens, verbatim word runs, 5-gram shingle overlap and char n-gram TF-IDF cosine, with a 0-100 leak score and CI exit codes. |
| 010 | 2026-11-27 | [Password Strength Auditor](projects/010-password-strength-auditor/) | Security | Estimates attacker guesses by finding common passwords, l33t words, keyboard walks, sequences, repeats, dates and personal info, then picks the cheapest decomposition with dynamic programming; 0-4 score, crack times and policy warnings. |
| 011 | 2026-11-28 | [GitHub Actions Workflow Auditor](projects/011-gha-workflow-auditor/) | Python Tooling | Offline linter for CI workflows that flags unpinned actions, script injection from PR titles, pwn-request checkouts, write-all tokens, echoed secrets, curl-pipe-shell and self-hosted runners on PRs, with line numbers and a 0-100 risk score. |
| 012 | 2026-11-29 | [Dataset Poisoning Detector](projects/012-dataset-poisoning-detector/) | AI/ML | Audits a labelled text CSV before training for backdoor trigger tokens, conflicting duplicates and label-flip suspects using TF-IDF k-NN votes, with row numbers and a 0-100 risk score. |
| 013 | 2026-11-30 | [CSP Header Auditor](projects/013-csp-header-auditor/) | Security | Offline Content-Security-Policy auditor that flags 'unsafe-inline'/'unsafe-eval' scripts, wildcard and CDN-gadget sources, missing object-src/base-uri/frame-ancestors, plain-http sources and typos, honouring nonces and 'strict-dynamic', with a 0-100 risk score and A-F grade. |
| 014 | 2026-12-01 | [Log PII Redactor](projects/014-log-pii-redactor/) | Python Tooling | Scrubs logs before sharing: e-mails, IPs, Luhn-valid cards and mod-97-valid IBANs become stable HMAC pseudonyms, passwords, bearer tokens and JWTs are masked, with a per-kind report and a --check CI gate. |
| 015 | 2026-12-03 | [Model Pickle Scanner](projects/015-model-pickle-scanner/) | AI Security | Checks .pkl and PyTorch .pt model files for load-time code execution without unpickling: emulates the opcode stack to recover every import (incl. STACK_GLOBAL via the memo), flags os/subprocess/eval-style calls, with a 0-100 risk score and CI exit codes. |
| 016 | 2026-12-04 | [Access Policy Prover](projects/016-access-policy-prover/) | Security | Proves security properties of IAM-style Allow/Deny policies with the Z3 SMT solver (wildcards, MFA, source-IP CIDRs): every property is PROVED for all requests or VIOLATED with a concrete counterexample, plus dead and redundant statements. |
| 017 | 2026-12-05 | [RAG Groundedness Checker](projects/017-rag-groundedness-checker/) | AI/ML | Checks every sentence of an LLM answer against its retrieved context: clause-level evidence matching plus number, negation and unknown-entity checks give SUPPORTED / PARTIAL / UNSUPPORTED / CONTRADICTED verdicts and a 0-100 groundedness score with CI exit codes. |
| 018 | 2026-12-06 | [Archive Safety Inspector](projects/018-archive-safety-inspector/) | Python Tooling | Checks .zip/.tar archives before extraction without writing a file: flags Zip Slip path traversal, absolute paths, escaping symlinks and hard links, decompression bombs, case-colliding duplicates, setuid bits and device entries, with a 0-100 risk score and CI exit codes. |
| 019 | 2026-12-05 | [Webhook Signature Verifier](projects/019-webhook-signature-verifier/) | Security | Verifies HMAC-SHA256 webhook requests the careful way (`t=…,v1=…` and `sha256=` headers): timestamp window, constant-time compare against every active secret for key rotation and a bounded replay cache; every request gets a reason code next to what a naive `==` check would have accepted, with CI exit codes. |
| 020 | 2026-12-06 | [Benchmark Contamination Checker](projects/020-benchmark-contamination-checker/) | AI/ML | Checks how much of an eval set already appears in a training corpus: hashed word 13-gram overlap, longest exact word run and MinHash Jaccard label each item CLEAN / PARTIAL / CONTAMINATED, with the contamination rate, the score on the clean subset and CI exit codes. |
| 021 | 2026-12-07 | [Import Cycle Detector](projects/021-import-cycle-detector/) | Python Tooling | Finds circular imports without importing the code: parses every file with `ast`, resolves relative imports, runs Tarjan SCC on the import graph and prints each cycle as a shortest path with file:line edges, separating hard top-level cycles from deferred ones, with `--json`/`--dot` output and CI exit codes. |
| 022 | 2026-12-08 | [SSH Server Config Auditor](projects/022-sshd-config-auditor/) | Security | Audits an OpenSSH sshd_config offline the way sshd reads it (first value wins, Match blocks, OpenSSH defaults for absent keywords): 15 hardening rules from root/empty-password login to weak ciphers, KEX, MACs and host keys, with line numbers, a 0-100 risk score, an A-F grade and CI exit codes. |
| 023 | 2026-12-09 | [Classifier Calibration Checker](projects/023-calibration-checker/) | AI/ML | Checks whether a binary classifier's probabilities can be trusted: reliability bins, ECE/MCE, Brier score with the Murphy decomposition, an ASCII reliability diagram and a temperature-scaling fix with ECE before and after. |
| 024 | 2026-12-10 | [Password Hash Auditor](projects/024-password-hash-auditor/) | Security | Audits stored password hashes without cracking them: identifies argon2/bcrypt/scrypt/PBKDF2/crypt/LDAP/raw-hex formats, checks cost parameters against OWASP minimums, flags shared hashes, and rates each account STRONG/LEGACY/WEAK/BROKEN with a 0-100 risk score and CI exit codes. |
| 025 | 2026-12-17 | [ReDoS Checker](projects/025-redos-checker/) | Python Tooling | Finds regexes in Python code that can backtrack catastrophically: builds a position automaton for every `re.*` pattern, searches it for exponential and polynomial ambiguity and prints the input that triggers the slowdown with exact path counts, with `--json` output and CI exit codes. |
| 026 | 2026-12-18 | [Membership Inference Risk Auditor](projects/026-membership-inference-auditor/) | AI/ML | Measures how much a model leaks training-set membership through its loss: runs the loss-threshold attack on your own model and reports the attack AUC with a 95% CI, best advantage, TPR at 1% and 0.1% FPR, the exposed records and the leakiest class, with LOW/MODERATE/HIGH verdicts and CI exit codes. |
| 027 | 2026-12-19 | [CORS Policy Auditor](projects/027-cors-policy-auditor/) | Security | Audits a CORS policy offline: replays attacker-style origins (suffix append, prefix join, unescaped dot, null, plain http) built from your trusted domains through your server's own regex matching, plus 12 static rules, reporting every bypass origin with a 0-100 risk score, an A-F grade and CI exit codes. |

## Running any project

```bash
cd projects/<NNN-name>
pip install -r requirements.txt   # if present
python -m pytest -q
```

## License

[MIT](LICENSE)
