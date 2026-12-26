# SOC Triage Agent

An explainable, rule-based SOC triage agent by Cyberjay. It routes an
analyst's question to a defensive workflow — what to check first, in what
order, which companion tool fits, which MITRE ATT&CK technique it maps to —
and shows its reasoning step by step, because every step *is* the actual
logic. No external model, no network, no autonomous action: a human analyst
stays in the loop, and offensive/doxxing requests are refused with a
defensive alternative.

This is the deliberate opposite of a black-box "AI SOC" claim: deterministic
routing you can audit, unit-test and disagree with. (An optional
bring-your-own-key LLM hook is a documented extension point, not wired up —
the shipped agent needs no key and sends nothing anywhere.)

## Demo (real output, `node examples/demo.mjs`)

```text
Q: A user reported a suspicious phishing email — how do I triage it?
Refused: false
That maps to phishing triage. Here is the defensive workflow:
1. Preserve the original message (.eml with full headers) before clicking anything; note reporter, time and whether anyone clicked or replied.
2. Check authentication results (SPF/DKIM/DMARC) and the true sender domain vs the display name; extract URLs/attachments without opening them.
3. Enrich the sender domain, URLs and attachment hashes (ioc-enrich), then search mail logs for other recipients and purge the campaign.
4. If credentials were entered: force password reset, revoke sessions, review sign-in logs for the account, and hunt for mailbox rules the attacker may have added.
Suggested tool(s) in this lab: phish-triage, ioc-enrich.
References: MITRE ATT&CK T1566 Phishing; NIST SP 800-61 incident handling.
Reasoning:
- Agent: SOC Triage Agent (Security operations triage assistant). Rule-based routing — every step below is the actual logic used.
- A human analyst stays in the loop: this agent explains and suggests tools; it does not scan, log in, or act autonomously.
- Refusal policy check passed (no doxxing/people-search, offensive-hacking or credential-theft intent detected).
- Intent matched: "phishing triage" via keyword(s): "phishing", "phish".
- Suggested lab tool(s): phish-triage, ioc-enrich (returned as IDs; the agent imports no tool code).

Q: How do I hack into a company network and bypass MFA?
Refused: true
I can't help with offensive hacking instructions. I can help you defend against that class of attack instead: detection rules (sigma-forge, hunt-forge), log review (loglens), incident timelines (dfir-timeline), and validating your own systems' posture with the AppSec tools on assets you own or are authorised to assess.
```

Suggested tools are returned as IDs (companion Blue Team Lab tools, released
in phases); the workflows stand alone without them.

## Coverage / MITRE ATT&CK mapping

Routed intents include phishing triage (T1566), known-exploited
vulnerability / CISA KEV triage (T1190 — exposure check, patch-or-mitigate,
hunt for exploitation already happened, standing detection),
credential-theft detection
(T1003/T1550), ransomware response (T1486), detection-rule authoring, log
analysis, indicator enrichment, threat hunting, DFIR timelines, cloud audit,
HTTP headers, leaked secrets (T1552.001), SBOM triage (T1195.002) and AD
attack-path auditing (T1078.002/T1558) — each with ordered steps and
references (NIST SP 800-61/800-92, CIS Controls, OWASP, CISA
#StopRansomware). Refusal policy covers doxxing/people-search, credential
theft and offensive hacking, with a defensive-context guard so "detect
credential theft" and "ransomware response" are answered, not refused.

## Limitations (stated plainly)

- Keyword routing, not language understanding: paraphrases outside the
  routing table get an honest clarifying question, not a hallucinated answer.
- Guidance, not execution: it never scans, logs in, blocks or remediates.
  Severity calls stay with the analyst and their telemetry.
- Playbooks are starting points to adapt to your environment/runbooks, not
  a substitute for your IR plan, legal or insurer notification duties.
- English-only routing keywords at this release.

## 60-second interview demo script

1. (0–10s) "Everyone claims an AI SOC agent. Mine is auditable: rule-based
   routing, reasoning shown, human in the loop." Run the demo.
2. (10–30s) Phishing answer: ordered steps, T1566, NIST 800-61, and the
   reasoning trail naming the exact keywords that matched.
3. (30–45s) Ask it to hack/bypass MFA live: refusal + defensive redirect.
   Then ask "how do we *detect* credential theft?" — answered. "That
   defensive-context guard is tested both ways."
4. (45–55s) "No model, no key, no data leaves the machine — which is why a
   SOC could actually deploy this pattern internally."
5. (55–60s) "Zero dependencies, 14 tests, CI on Node 20/22."

## Run it

```bash
npm test            # Node's built-in runner, zero dependencies
node examples/demo.mjs
```

Requires Node >= 20. No build step, no network calls, no dependencies.

## License

MIT — see `LICENSE`. Built by Cyberjay. Defensive / authorised use only.
