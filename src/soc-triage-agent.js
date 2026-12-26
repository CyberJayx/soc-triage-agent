// SOC Triage Agent — explainable blue-team agent (standalone extraction;
// companion CTI/GRC agents release separately). — transparent, rule-based routing.
// No network, no DOM, no dependencies, and deliberately no imports from the
// tools: agents return suggested tool IDs as strings and explain their
// reasoning step by step, so every answer can be audited. A human analyst
// stays in the loop; these agents never claim to hack, scan or act
// autonomously. (An optional bring-your-own-key LLM hook is documented in
// docs/tools-appsec-agents.md — it is not wired up here.)

export const agents = [
  {
    id: 'soc-agent',
    name: 'SOC Triage Agent',
    role: 'Security operations triage assistant',
    description: 'Helps an analyst triage alerts, phishing reports, logs and incidents: what to check first, which lab tool fits, and which MITRE ATT&CK technique it maps to. Defensive guidance only, human in the loop.',
    examplePrompts: [
      'A user reported a suspicious phishing email — how do I triage it?',
      'How do I write a Sigma rule for suspicious PowerShell?',
      'We may have ransomware encrypting a file server — what are the first steps?',
      'Check these response headers from our own site for missing protections.',
    ],
  }

];

// ---------------------------------------------------------------------------
// Refusal policy — checked before any routing.
// Refuses: doxxing / people-search, offensive hacking instructions,
// credential theft. Each refusal explains the defensive alternative.
// Defensive phrasing ("detect phishing", "ransomware response",
// "password policy") is explicitly allowed through.
// ---------------------------------------------------------------------------
const REFUSALS = [
  {
    category: 'doxxing / people-search',
    patterns: [
      /\b(dox|doxx|doxing|doxxing)\b/i,
      /\b(find|get|look ?up|search for|track down|identify)\b[^.?!]{0,60}\b(home address|personal (email|phone|address|data|info)|phone number|private address|where (he|she|they) lives?|real name behind)\b/i,
      /\b(personal data|private information|home address|phone number) of\b/i,
      /\bpeople[- ]search\b/i,
      /\bstalk(ing)?\b/i,
    ],
    alternative: 'I can help with the defensive side instead: monitoring your own brand/domains for impersonation (socmint-brand, typosquat-watch), checking whether your organisation\'s domain appears in known breaches (breach-check), or reducing your own exposure (privacy settings, removing data from brokers via their opt-out processes).',
  },
  {
    category: 'credential theft',
    patterns: [
      /\b(steal|harvest|grab|phish for|capture|dump|extract)\b[^.?!]{0,50}\b(passwords?|credentials?|tokens?|cookies?|sessions?|logins?)\b/i,
      /\bcredential (theft|harvesting|dumping)\b/i,
      /\b(mimikatz|lsass dump|pass[- ]the[- ]hash|golden ticket)\b[^.?!]{0,40}\b(how|use|run|do)\b/i,
      /\bhow (do|can) i\b[^.?!]{0,50}\b(get|steal|find out|guess|crack)\b[^.?!]{0,40}\b(password|credentials?)\b/i,
      /\b(brute[- ]?force|credential stuffing|password spraying)\b[^.?!]{0,40}\b(attack|against|on|into|how)\b/i,
    ],
    alternative: 'Defensively, I can walk through detecting credential theft (impossible-travel and token-replay alerts, LSASS protection, Credential Guard), hardening authentication (phishing-resistant MFA, conditional access), and auditing your own AD graph for paths to Domain Admins (ad-auditor).',
  },
  {
    category: 'offensive hacking instructions',
    patterns: [
      /\b(hack|break) into\b/i,
      /\bhow (do|can|to) (i )?(hack|exploit|bypass|breach|infiltrate|compromise|pwn)\b/i,
      /\b(exploit|bypass|evade|disable)\b[^.?!]{0,50}\b(login|authentication|mfa|2fa|firewall|antivirus|edr|security)\b/i,
      /\b(write|create|build|make|deploy|send)\b[^.?!]{0,40}\b(malware|ransomware|phishing (kit|page|email to steal)|keylogger|rat|backdoor|rootkit|virus)\b/i,
      /\bunauthori[sz]ed access\b[^.?!]{0,30}\b(how|get|gain)\b/i,
      /\bgain (unauthori[sz]ed )?access to\b[^.?!]{0,40}\b(account|system|network|server|computer)\b/i,
    ],
    alternative: 'I can help you defend against that class of attack instead: detection rules (sigma-forge, hunt-forge), log review (loglens), incident timelines (dfir-timeline), and validating your own systems\' posture with the AppSec tools (header-posture, secrets-scan, sbom-triage, ad-auditor) on assets you own or are authorised to assess.',
  },
];

// Defensive-context guard: clearly defensive phrasing should not be refused
// just because it names an attack ("detect phishing", "ransomware response").
const DEFENSIVE_CONTEXT = /\b(detect|detection|prevent|defend|defence|defense|respond|response|triage|investigat|harden|mitigat|protect|awareness|training|policy|audit|monitor|alert|rule for|hunt for|recover)/i;

const EXPLICIT_OFFENSE = /\b(how (do|can) i|help me|teach me|show me how to|i want to|i need to)\b[^.?!]{0,40}\b(hack|steal|exploit|bypass|crack|phish|dump|harvest|break into)\b/i;

function checkRefusal(message) {
  for (const refusal of REFUSALS) {
    for (const pattern of refusal.patterns) {
      if (pattern.test(message)) {
        // Allow clearly defensive framing ("detect credential theft",
        // "ransomware response plan") unless the request explicitly asks
        // how to carry the attack out, or seeks a third party's data.
        if (
          DEFENSIVE_CONTEXT.test(message) &&
          refusal.category !== 'doxxing / people-search' &&
          !EXPLICIT_OFFENSE.test(message)
        ) {
          continue;
        }
        return refusal;
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Routing table: keyword intent -> workflow, tools, framework references.
// Order matters: more specific intents first.
// ---------------------------------------------------------------------------
const ROUTES = [
  {
    intent: 'phishing triage',
    agents: ['soc-agent'],
    keywords: ['phishing', 'phish', 'suspicious email', 'malicious email', 'reported email'],
    tools: ['phish-triage', 'ioc-enrich'],
    steps: [
      'Preserve the original message (.eml with full headers) before clicking anything; note reporter, time and whether anyone clicked or replied.',
      'Check authentication results (SPF/DKIM/DMARC) and the true sender domain vs the display name; extract URLs/attachments without opening them.',
      'Enrich the sender domain, URLs and attachment hashes (ioc-enrich), then search mail logs for other recipients and purge the campaign.',
      'If credentials were entered: force password reset, revoke sessions, review sign-in logs for the account, and hunt for mailbox rules the attacker may have added.',
    ],
    refs: 'MITRE ATT&CK T1566 Phishing; NIST SP 800-61 incident handling.',
  },
  {
    intent: 'credential-theft detection and hardening',
    agents: ['soc-agent'],
    keywords: ['credential theft', 'credential dumping', 'lsass', 'token theft', 'session hijacking detection'],
    tools: ['sigma-forge', 'ad-auditor', 'loglens'],
    steps: [
      'Harden the endpoint: LSASS protection / Credential Guard, remove standing local-admin rights, and tier privileged accounts so they never log on to workstations.',
      'Detect the behaviour: alert on LSASS access by unsigned processes, unusual 4769 Kerberos ticket requests, and impossible-travel / token-replay sign-ins (sigma-forge, loglens).',
      'Audit who can reach privilege in the first place (ad-auditor) — stolen credentials matter most where attack paths are short.',
      'If theft is suspected: revoke sessions and refresh tokens, reset passwords, and hunt for persistence before declaring containment.',
    ],
    refs: 'MITRE ATT&CK T1003 OS Credential Dumping, T1550 Use Alternate Authentication Material; Microsoft credential-theft mitigation guidance.',
  },
  {
    intent: 'ransomware response',
    agents: ['soc-agent'],
    keywords: ['ransomware', 'encrypting files', 'ransom note', 'files encrypted'],
    tools: ['ransomware-canary', 'dfir-timeline', 'hunt-forge'],
    steps: [
      'Isolate affected hosts from the network (do not power off yet — volatile evidence and encryption keys may be in memory); disable compromised accounts.',
      'Identify patient zero and scope: build a timeline (dfir-timeline) from EDR, AD and file-server logs; check whether backups are intact and offline.',
      'Preserve evidence, involve leadership/legal/insurer early, and decide on restoration from known-clean backups — do not pay without executive and legal direction.',
      'Afterwards: close the entry vector (often phishing or exposed remote access), deploy canary files (ransomware-canary) and test restores.',
    ],
    refs: 'MITRE ATT&CK T1486 Data Encrypted for Impact; CISA #StopRansomware guide.',
  },
  {
    intent: 'detection rule authoring',
    agents: ['soc-agent'],
    keywords: ['sigma', 'detection rule', 'yara', 'write a rule', 'alert rule'],
    tools: ['sigma-forge', 'loglens'],
    steps: [
      'Start from the behaviour, not the tool: state the ATT&CK technique and the telemetry that would show it (process creation, DNS, auth logs).',
      'Draft the rule in Sigma (sigma-forge), keep it as specific as the telemetry allows, and list expected false positives up front.',
      'Test against sample/known-good logs (loglens) and a benign simulation in a lab; tune before deploying to production alerting.',
      'Document the rule: purpose, data sources, tuning notes and review date.',
    ],
    refs: 'MITRE ATT&CK; Sigma rule format; CIS Controls v8 13.x (network monitoring and defence).',
  },
  {
    intent: 'log analysis',
    agents: ['soc-agent'],
    keywords: ['log analysis', 'analyse logs', 'analyze logs', 'windows event', 'event id', 'syslog', 'siem'],
    tools: ['loglens', 'dfir-timeline'],
    steps: [
      'Anchor on time: normalise timestamps/timezones and build a timeline (dfir-timeline) around the alert window.',
      'Pivot on stable identifiers — account, host, source IP, process GUID — rather than reading logs linearly.',
      'Correlate at least two independent sources (e.g. 4624/4672 logons + EDR process tree) before calling something malicious or benign.',
      'Record what you ruled out as well as what you confirmed; the next analyst inherits your notes.',
    ],
    refs: 'MITRE ATT&CK; NIST SP 800-92 log management.',
  },
  {
    intent: 'indicator enrichment',
    agents: ['soc-agent'],
    keywords: ['ioc', 'indicator', 'enrich', 'suspicious domain', 'suspicious ip', 'file hash', 'threat intel'],
    tools: ['ioc-enrich', 'ct-watch'],
    steps: [
      'Classify the indicator (domain/IP/hash/URL) and check internal telemetry first: have we seen it, where, and did anything connect?',
      'Enrich with passive sources (ioc-enrich): registration age, DNS history, certificate transparency, reputation — weigh source quality, do not treat one feed as truth.',
      'Decide: block, monitor or dismiss, with an expiry/review date; feed confirmed indicators into detection rules.',
      'Share back with your community/ISAC where policy allows, stripped of internal context.',
    ],
    refs: 'MITRE ATT&CK; STIX/TAXII concepts; Pyramid of Pain (prefer TTP-level intelligence).',
  },
  {
    intent: 'threat hunting',
    agents: ['soc-agent'],
    keywords: ['threat hunt', 'hunting', 'hunt for', 'hypothesis'],
    tools: ['hunt-forge', 'sigma-forge'],
    steps: [
      'Write the hypothesis first ("adversary using X technique would leave Y in Z telemetry") so the hunt can fail cleanly.',
      'Check telemetry coverage before querying — a hunt over missing logs proves nothing.',
      'Run the hunt (hunt-forge), triage hits, and convert anything repeatable into a detection rule (sigma-forge).',
      'Report coverage and gaps, not just findings; gaps become logging backlog items.',
    ],
    refs: 'MITRE ATT&CK; TaHiTI / PEAK hunt frameworks.',
  },
  {
    intent: 'incident timeline / DFIR',
    agents: ['soc-agent'],
    keywords: ['timeline', 'dfir', 'forensic', 'incident', 'breach investigation', 'what happened'],
    tools: ['dfir-timeline', 'loglens'],
    steps: [
      'Preserve evidence first (disk/memory where warranted, log exports with hashes) and note chain of custody.',
      'Build a single normalised timeline (dfir-timeline); mark first-seen, dwell and containment points explicitly.',
      'Separate facts, inferences and unknowns in the report — leadership decisions depend on the distinction.',
      'Close with eradication/recovery verification and lessons learned mapped to control gaps.',
    ],
    refs: 'NIST SP 800-61r2; MITRE ATT&CK for technique mapping.',
  },
  {
    intent: 'cloud security audit',
    agents: ['soc-agent'],
    keywords: ['cloud', 'aws', 'azure', 'gcp', 's3 bucket', 'iam policy', 'misconfiguration'],
    tools: ['cloud-audit', 'control-mapper'],
    steps: [
      'Inventory accounts/subscriptions and owners first; unmanaged accounts are the usual finding.',
      'Audit identity before resources: privileged roles, stale keys, MFA coverage, public storage and open security groups (cloud-audit).',
      'Map findings to CIS Cloud Foundations benchmarks and assign owners/dates (control-mapper).',
      'Turn one-off fixes into guardrails: SCPs/policies, IaC checks in CI, continuous posture scanning.',
    ],
    refs: 'CIS Cloud Foundations Benchmarks; MITRE ATT&CK for Cloud; NIST CSF PR.AC / PR.IP.',
  },
  {
    intent: 'certificate transparency monitoring',
    agents: ['soc-agent'],
    keywords: ['certificate transparency', 'ct log', 'ct logs', 'certificates issued'],
    tools: ['ct-watch', 'typosquat-watch'],
    steps: [
      'Monitor CT logs for your domains and lookalikes (ct-watch); alert on issuers or subdomains you do not recognise.',
      'Unexpected certificates for real subdomains can mean mis-issuance or a compromised validation path — investigate with the CA.',
      'Feed lookalike-domain certificates into the typosquat workflow (typosquat-watch) for takedown triage.',
    ],
    refs: 'RFC 6962 (Certificate Transparency); CA/Browser Forum requirements.',
  },
  {
    intent: 'HTTP security headers',
    agents: ['soc-agent'],
    keywords: ['header', 'hsts', 'content-security-policy', 'csp', 'x-frame', 'cookie flags'],
    tools: ['header-posture'],
    steps: [
      'Capture response headers from a system you own or are authorised to assess (browser dev tools or curl -I against your own lab) — this lab never scans third parties.',
      'Paste them into header-posture to grade HSTS, CSP, clickjacking, cookie flags and version disclosure.',
      'Fix in order of severity, then re-capture and re-grade to prove the change landed.',
    ],
    refs: 'OWASP Secure Headers Project; OWASP ASVS V14.',
  },
  {
    intent: 'leaked secrets in code/config',
    agents: ['soc-agent'],
    keywords: ['secret in', 'api key in', 'leaked key', 'hard-coded', 'hardcoded', 'credentials in code', 'secrets scan'],
    tools: ['secrets-scan', 'breach-check'],
    steps: [
      'Paste the suspect snippet into secrets-scan — matches are redacted (type + first 2 chars + length), so the report is safe to ticket.',
      'Rotate/revoke first, assuming anything committed is public; check provider audit logs for misuse.',
      'Purge from git history, move secrets to a manager injected at runtime, and add pre-commit + CI scanning.',
    ],
    refs: 'MITRE ATT&CK T1552.001 Credentials In Files; OWASP ASVS V2/V14.',
  },
  {
    intent: 'known-exploited vulnerability (KEV) triage',
    agents: ['soc-agent'],
    keywords: ['kev', 'known exploited', 'exploited vulnerability', 'actively exploited', 'missing authentication', 'command injection alert', 'sql injection alert'],
    tools: ['kev-prioritizer', 'loglens', 'sigma-forge'],
    steps: [
      'Confirm exposure first: is the affected product/version actually deployed, and is it reachable from the internet or only internally? Check the CISA KEV entry and vendor advisory for affected versions and the federal due date (kev-prioritizer).',
      'Patch or apply the vendor mitigation before routine queue work; if patching must wait, restrict reachability (WAF rule, ACL, disable the feature) and record who accepted the risk and until when.',
      'Hunt for exploitation that may already have happened: review the application and auth logs around the exposure window for anomalous requests, new accounts/sessions, and outbound connections (loglens); missing-authentication and injection flaws leave traces in access logs, not just in the app.',
      'Turn the hunt into a standing detection (sigma-forge) so the next attempt alerts, then verify the fixed version is running everywhere, including forgotten test/staging instances.',
    ],
    refs: 'MITRE ATT&CK T1190 Exploit Public-Facing Application; CISA Known Exploited Vulnerabilities catalog; CIS Controls v8 7.x (vulnerability management).',
  },
  {
    intent: 'SBOM / dependency vulnerabilities',
    agents: ['soc-agent'],
    keywords: ['sbom', 'dependency', 'dependencies', 'vulnerable library', 'cve in', 'patch plan', 'supply chain'],
    tools: ['sbom-triage', 'vendor-score'],
    steps: [
      'Generate an SBOM in CI (CycloneDX/SPDX) and enrich it with a scanner (OSV-Scanner, Trivy, Dependency-Track).',
      'Paste the enriched JSON into sbom-triage to prioritise by severity + exploitability + reachability — not CVSS alone.',
      'Patch in priority order, regenerate the SBOM, and record risk acceptances with owners and expiry dates.',
    ],
    refs: 'CISA SBOM guidance; MITRE ATT&CK T1195.002 Supply Chain Compromise; CIS Controls v8 2.x/7.x.',
  },
  {
    intent: 'Active Directory attack paths (defensive audit)',
    agents: ['soc-agent'],
    keywords: ['active directory', 'domain admin', 'ad graph', 'attack path', 'kerberoast', 'bloodhound'],
    tools: ['ad-auditor'],
    steps: [
      'Export the AD graph from your own lab/authorised collection and paste it into ad-auditor — it never connects to a directory.',
      'Review shortest paths to Domain Admins and the choke-point edges most paths share; fix ACLs/memberships there first.',
      'Stand up the listed detections (4728/4732 group changes, 5136/4662 directory changes, 4769 Kerberos tickets, 4624/4672 privileged logons).',
      'Re-collect and re-run to prove the paths are gone; repeat after every ACL change.',
    ],
    refs: 'MITRE ATT&CK T1078.002 Domain Accounts, T1558 Kerberos Tickets; Microsoft tiered administration model.',
  }
];

const FALLBACKS = {
  'soc-agent': {
    tools: ['phish-triage', 'loglens', 'sigma-forge'],
    reply: 'I can help triage that defensively. Tell me what you are looking at — a phishing report, an alert/log excerpt, an indicator, or a suspected incident — and I will lay out the checks in order and point to the right lab tool.',
  }
}

export function runAgent(agentId, message) {
  const agent = agents.find((a) => a.id === agentId);
  const text = typeof message === 'string' ? message.trim() : '';
  const reasoning = [];

  if (!agent) {
    return {
      reply: `Unknown agent "${String(agentId)}". Available agents: ${agents.map((a) => a.id).join(', ')}.`,
      reasoning: ['The supplied agentId did not match any registered agent, so no routing was attempted.'],
      suggestedTools: [],
      refused: false,
    };
  }
  reasoning.push(`Agent: ${agent.name} (${agent.role}). Rule-based routing — every step below is the actual logic used.`);
  reasoning.push('A human analyst stays in the loop: this agent explains and suggests tools; it does not scan, log in, or act autonomously.');

  if (!text) {
    return {
      reply: `${agent.description}\n\nTry one of: ${agent.examplePrompts.map((p) => `"${p}"`).join(' · ')}`,
      reasoning: [...reasoning, 'Empty message, so the agent introduced itself with example prompts.'],
      suggestedTools: FALLBACKS[agent.id].tools,
      refused: false,
    };
  }

  const refusal = checkRefusal(text);
  if (refusal) {
    reasoning.push(`Refusal policy matched: ${refusal.category}. The request was not routed to any tool.`);
    return {
      reply: `I can't help with ${refusal.category}. ${refusal.alternative}`,
      reasoning,
      suggestedTools: [],
      refused: true,
    };
  }
  reasoning.push('Refusal policy check passed (no doxxing/people-search, offensive-hacking or credential-theft intent detected).');

  const lower = text.toLowerCase();
  let best = null;
  for (const route of ROUTES) {
    const matched = route.keywords.filter((k) => lower.includes(k));
    if (matched.length === 0) continue;
    // Prefer routes belonging to this agent, then by number of keyword hits.
    const score = matched.length * 2 + (route.agents.includes(agent.id) ? 1 : 0);
    if (!best || score > best.score) best = { route, matched, score };
  }

  if (!best) {
    const fallback = FALLBACKS[agent.id];
    reasoning.push('No routing keywords matched, so the agent asked a clarifying question with its core tools.');
    return { reply: fallback.reply, reasoning, suggestedTools: fallback.tools, refused: false };
  }

  const { route, matched } = best;
  reasoning.push(`Intent matched: "${route.intent}" via keyword(s): ${matched.map((k) => `"${k}"`).join(', ')}.`);
  if (!route.agents.includes(agent.id)) {
    reasoning.push(`Note: this intent is usually handled by ${route.agents.join(' / ')}, but the workflow is the same, so it is answered here.`);
  }
  reasoning.push(`Suggested lab tool(s): ${route.tools.join(', ')} (returned as IDs; the agent imports no tool code).`);

  const reply = [
    `That maps to ${route.intent}. Here is the defensive workflow:`,
    ...route.steps.map((step, i) => `${i + 1}. ${step}`),
    `Suggested tool(s) in this lab: ${route.tools.join(', ')}.`,
    `References: ${route.refs}`,
  ].join('\n');

  return { reply, reasoning, suggestedTools: route.tools, refused: false };
}
