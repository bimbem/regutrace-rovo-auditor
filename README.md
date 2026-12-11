# ReguTrace Rovo — Regulated FinTech Change-Control, Separation-of-Duties & SHA-256 Attestation Auditor

> **Atlassian Codegeist 2026 Submission**
> - **Primary Category:** Apps for Specialized Industries (FinTech, Digital Banking, Payments & Regulated Critical Infrastructure)
> - **Bonus Prize Pool:** Best Agents (`rovo:agent` + 4 Forensic Change-Control Actions + Native UI Kit 2)
> - **Runtime:** Atlassian Forge (`nodejs24.x` `arm64`, `@forge/react` v12, `@forge/api`, `@forge/kvs`, zero external egress — *Runs on Atlassian* eligible)

---

## 1. Specialized Industry Problem

Financial institutions, payment processors, and EU-regulated digital banks operating under **SOC 2 Type II (`CC8.1`)**, **PCI-DSS v4.0 (`Req 6.3 & 6.5`)**, and **EU DORA (`Article 9.4(e)` ICT Change Management)** cannot legally ship production changes the way consumer startups do:
1. **Separation of Duties (Dual Control):** An engineer who authored or owns a card-vault or payment-ledger ticket is strictly prohibited from self-approving it into production (`implementer != approver`).
2. **Mandatory Backout & Pre-Deploy UAT Evidence:** Every production change requires verifiable staging/UAT evidence and an explicit rollback/backout procedure.
3. **Zero Unresolved Security / CVE Blockers:** Changes linked to open CVEs or PCI security defects must be blocked automatically.
4. **Tamper-Evident Audit Packets:** External QSAs and SOC 2 examiners demand cryptographic proof of ticket compliance state at release time—not manual screenshots assembled weeks later.

**ReguTrace Rovo** embeds an autonomous **Rovo Compliance Auditor Agent** and **SHA-256 hash-chained attestation ledger** directly inside Jira and Confluence.

---

## 2. Architecture & Forge Modules

| Module Type | Key | Purpose |
|---|---|---|
| `rovo:agent` | `regutrace-auditor` | **ReguTrace Compliance Auditor** Rovo Agent with specialized SOC 2 / PCI-DSS / EU DORA prompt, conversation starters, and 4 live forensic actions |
| `action` (×4) | `audit-change-compliance`, `verify-sod`, `seal-attestation`, `scan-audit-queue` | Deterministic multi-framework compliance evaluation, Separation-of-Duties forensics, and SHA-256 ledger sealing |
| `jira:issuePanel` | `regutrace-panel` | Native UI Kit 2 Compliance Control Panel on every Jira ticket (`HorizontalBarChart`, clause-by-clause forensic evidence table, SoD violation detector, and SHA-256 examiner JSON viewer) |
| `jira:globalPage` | `regutrace-ledger` | Regulated Change Queue (`BarChart`), cryptographic SHA-256 Attestation Chain verifier (`prevSealHash -> sealHash`), and **1-Click Regulated FinTech Scenario Seeder** |

---

## 3. Judge Quick-Start (Under 60 Seconds)

1. Install **ReguTrace Rovo** onto your Jira Cloud / Rovo test site via the Forge Sharing Installation Link on Devpost.
2. Open any Jira issue and find the **ReguTrace** panel, then its **Audit Queue** tab.
3. Click **"Seed Regulated FinTech Scenario"** — ReguTrace creates:
   - A **PCI-DSS Cardholder Tokenization** change ticket with a real **self-approval SoD violation comment** and an open linked **CVE-2026-8841 HSM vulnerability blocker** (`NON-COMPLIANT BLOCK`).
   - An **EU DORA SEPA Instant Settlement Circuit-Breaker** upgrade ticket with staging UAT and `<30s` feature-flag backout plan ready for peer approval & SHA-256 sealing.
4. Open either ticket in Jira to inspect the **ReguTrace SOC2 / PCI / DORA** panel, seal a **SHA-256 Attestation Packet**, or open **Rovo Chat -> ReguTrace Compliance Auditor** to interrogate your change queue conversationally!

---

## 4. Verification & Deployment

```bash
npm test
forge lint
forge deploy --non-interactive -e production
forge install --non-interactive --site <your-site>.atlassian.net --product jira -e production
```

## License

MIT — see [LICENSE](./LICENSE).
