import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import {
  analyzeSeparationOfDuties,
  buildComplianceAttestationSeal,
  evaluateChangeCompliance,
  verifyAttestationChain,
} from '../core/complianceEngine.js';

const SEAL_LEDGER_KEY = 'regutrace:seal-ledger-v1';

async function callJira(routePath, options = {}) {
  try {
    const res = await api.asUser().requestJira(routePath, options);
    if (res.status !== 401 && res.status !== 403) return res;
  } catch {
    // Headless or system invocation fallback
  }
  return api.asApp().requestJira(routePath, options);
}

async function callConfluence(routePath, options = {}) {
  try {
    const res = await api.asUser().requestConfluence(routePath, options);
    if (res.status !== 401 && res.status !== 403) return res;
  } catch {
    // Fallback to app context
  }
  return api.asApp().requestConfluence(routePath, options);
}

export async function searchJiraIssues(jql, fields = [], maxResults = 20) {
  const modern = await callJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jql, fields, maxResults }),
  });
  if (modern.ok) {
    const data = await modern.json();
    return Array.isArray(data.issues) ? data.issues : [];
  }
  const fieldParam = fields.join(',');
  const fallback = await callJira(
    route`/rest/api/3/search?jql=${jql}&fields=${fieldParam}&maxResults=${String(maxResults)}`,
    { headers: { Accept: 'application/json' } }
  );
  if (!fallback.ok) return [];
  const data = await fallback.json();
  return Array.isArray(data.issues) ? data.issues : [];
}

export async function fetchRegulatedIssueBundle(issueKey) {
  const fields =
    'summary,description,status,priority,issuetype,labels,assignee,reporter,issuelinks,subtasks,comment,updated,project';
  const issueRes = await callJira(
    route`/rest/api/3/issue/${issueKey}?fields=${fields}&expand=changelog`,
    { headers: { Accept: 'application/json' } }
  );
  if (!issueRes.ok) {
    const txt = await issueRes.text();
    throw new Error(`Unable to load Jira change record ${issueKey} (${issueRes.status}): ${txt}`);
  }
  const issue = await issueRes.json();
  const comments = Array.isArray(issue.fields?.comment?.comments)
    ? issue.fields.comment.comments
    : [];
  const changelogHistories = Array.isArray(issue.changelog?.histories)
    ? issue.changelog.histories
    : [];

  return { issue, comments, changelogHistories };
}

export async function fetchConfluencePolicyDocs(issueKey = '') {
  const matched = [];
  try {
    const res = await callConfluence(route`/wiki/api/v2/pages?limit=20&sort=-modified-date`, {
      headers: { Accept: 'application/json' },
    });
    if (res.ok) {
      const data = await res.json();
      for (const page of data.results || []) {
        const title = page.title || '';
        const lower = title.toLowerCase();
        if (
          lower.includes('policy') ||
          lower.includes('compliance') ||
          lower.includes('soc') ||
          lower.includes('pci') ||
          lower.includes('dora') ||
          lower.includes('runbook') ||
          lower.includes('change') ||
          (issueKey && lower.includes(issueKey.toLowerCase()))
        ) {
          matched.push({
            id: String(page.id),
            title,
            updatedAt: page.version?.createdAt || null,
          });
        }
      }
    }
  } catch {
    // Graceful fallback when Confluence has no pages yet
  }
  return matched;
}

export async function getActiveUserDisplayName() {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`, {
      headers: { Accept: 'application/json' },
    });
    if (res.ok) {
      const me = await res.json();
      return me.displayName || 'Compliance Reviewer';
    }
  } catch {
    // Ignore
  }
  return 'ReguTrace Rovo Auditor';
}

export async function auditIssueComplianceLive(issueKey) {
  const [{ issue, comments, changelogHistories }, policyPages, existingSeal] =
    await Promise.all([
      fetchRegulatedIssueBundle(issueKey),
      fetchConfluencePolicyDocs(issueKey),
      kvs.get(`regutrace:seal:${issueKey}`),
    ]);

  return evaluateChangeCompliance({
    issue,
    comments,
    changelogHistories,
    policyPages,
    existingSeal: existingSeal || null,
  });
}

export async function verifySoDLive(issueKey) {
  const { issue, comments, changelogHistories } = await fetchRegulatedIssueBundle(issueKey);
  return {
    issueKey: issue.key,
    summary: issue.fields?.summary || '',
    ...analyzeSeparationOfDuties({ issue, comments, changelogHistories }),
  };
}

export async function sealComplianceAttestationLive({
  issueKey,
  notes = '',
  postJiraCertificate = true,
}) {
  const [report, attesterName, currentLedgerRaw] = await Promise.all([
    auditIssueComplianceLive(issueKey),
    getActiveUserDisplayName(),
    kvs.get(SEAL_LEDGER_KEY),
  ]);

  // Ledger is stored oldest-first for deterministic SHA-256 hash-chain verification
  const ledgerOldestFirst = Array.isArray(currentLedgerRaw) ? currentLedgerRaw : [];
  const prevSealHash =
    ledgerOldestFirst.length > 0
      ? ledgerOldestFirst[ledgerOldestFirst.length - 1].sealHash
      : 'GENESIS_00000000000000000000000000000000000000000000000000000000';

  const seal = buildComplianceAttestationSeal({
    complianceReport: report,
    attesterName,
    notes:
      notes ||
      `Attested ${report.auditVerdict} (${report.complianceScore}/100) across SOC 2 CC8.1, PCI-DSS 6.5 & EU DORA Art. 9.4(e).`,
    prevSealHash,
  });

  const nextLedger = [...ledgerOldestFirst, seal].slice(-25);
  await kvs.set(`regutrace:seal:${report.issueKey}`, seal);
  await kvs.set(SEAL_LEDGER_KEY, nextLedger);

  let certificatePosted = false;
  if (postJiraCertificate) {
    try {
      const commentRes = await callJira(route`/rest/api/3/issue/${report.issueKey}/comment`, {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          body: {
            type: 'doc',
            version: 1,
            content: [
              {
                type: 'paragraph',
                content: [
                  {
                    type: 'text',
                    text: `[ReguTrace Compliance Seal] Verdict: ${seal.auditVerdict} (${seal.complianceScore}/100) | SHA-256: ${seal.shortHash}`,
                    marks: [{ type: 'strong' }],
                  },
                ],
              },
              {
                type: 'paragraph',
                content: [
                  {
                    type: 'text',
                    text: `Frameworks: SOC 2 CC8.1, PCI-DSS v4.0 Req 6.5, EU DORA Art. 9.4(e) | SoD: ${seal.sodStatus} | Prev Hash: ${seal.prevSealHash.slice(
                      0,
                      16
                    )}... | Notes: ${seal.notes}`,
                  },
                ],
              },
            ],
          },
        }),
      });
      certificatePosted = commentRes.ok;
    } catch {
      certificatePosted = false;
    }
  }

  return {
    seal,
    certificatePosted,
    chainStatus: verifyAttestationChain(nextLedger),
  };
}

export async function scanAuditReadinessQueueLive(projectKey = '', limit = 12) {
  const safeLimit = Math.min(20, Math.max(1, Number(limit) || 12));
  const jql = projectKey
    ? `project = "${projectKey}" ORDER BY updated DESC`
    : `created >= -3650d ORDER BY updated DESC`;

  const fields = [
    'summary',
    'description',
    'status',
    'priority',
    'issuetype',
    'labels',
    'assignee',
    'reporter',
    'issuelinks',
    'subtasks',
    'comment',
    'updated',
    'project',
  ];

  const [issues, policyPages, ledgerRaw] = await Promise.all([
    searchJiraIssues(jql, fields, safeLimit),
    fetchConfluencePolicyDocs(''),
    kvs.get(SEAL_LEDGER_KEY),
  ]);

  const ledgerOldestFirst = Array.isArray(ledgerRaw) ? ledgerRaw : [];
  const sealsByIssue = new Map();
  for (const s of ledgerOldestFirst) {
    sealsByIssue.set(s.issueKey, s);
  }

  const reports = issues.map((issue) =>
    evaluateChangeCompliance({
      issue,
      comments: Array.isArray(issue.fields?.comment?.comments)
        ? issue.fields.comment.comments
        : [],
      changelogHistories: [],
      policyPages,
      existingSeal: sealsByIssue.get(issue.key) || null,
    })
  );

  reports.sort((a, b) => a.complianceScore - b.complianceScore);

  const chainVerification =
    ledgerOldestFirst.length > 0 &&
    ledgerOldestFirst[0].prevSealHash ===
      'GENESIS_00000000000000000000000000000000000000000000000000000000'
      ? verifyAttestationChain(ledgerOldestFirst)
      : {
          valid: true,
          checkedCount: ledgerOldestFirst.length,
          headHash:
            ledgerOldestFirst[ledgerOldestFirst.length - 1]?.sealHash || 'GENESIS',
        };

  return {
    projectKey: projectKey || 'ALL',
    totalAudited: reports.length,
    counts: {
      auditReady: reports.filter((r) => r.auditVerdict === 'AUDIT READY').length,
      remediationRequired: reports.filter(
        (r) => r.auditVerdict === 'REMEDIATION REQUIRED'
      ).length,
      nonCompliantBlock: reports.filter(
        (r) => r.auditVerdict === 'NON-COMPLIANT BLOCK'
      ).length,
      sodViolations: reports.filter(
        (r) => r.sod.sodStatus === 'SOD_VIOLATION_SELF_APPROVAL'
      ).length,
    },
    reports,
    ledgerNewestFirst: [...ledgerOldestFirst].reverse(),
    chainVerification,
  };
}

/**
 * Seeds a realistic Regulated FinTech / Digital Banking Change-Control pair:
 *  1) A NON-COMPLIANT PCI-DSS card-vault change with self-approval violation & open CVE blocker
 *  2) A well-documented SEPA settlement change ready for independent review & SHA-256 attestation
 */
export async function seedRegulatedFintechScenario(targetProjectKey = '') {
  let projectKey = targetProjectKey;
  if (!projectKey) {
    const projRes = await callJira(route`/rest/api/3/project/search?maxResults=5`, {
      headers: { Accept: 'application/json' },
    });
    if (!projRes.ok) {
      throw new Error('No accessible Jira project found. Please create a Jira project first.');
    }
    const projData = await projRes.json();
    const first = projData.values?.[0];
    if (!first) {
      throw new Error('No Jira projects exist yet on this site.');
    }
    projectKey = first.key;
  }

  let currentAccountId = null;
  try {
    const meRes = await api.asUser().requestJira(route`/rest/api/3/myself`, {
      headers: { Accept: 'application/json' },
    });
    if (meRes.ok) {
      const me = await meRes.json();
      currentAccountId = me.accountId || null;
    }
  } catch {
    currentAccountId = null;
  }

  const metaRes = await callJira(
    route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`,
    { headers: { Accept: 'application/json' } }
  );
  let issueTypeId = null;
  if (metaRes.ok) {
    const metaData = await metaRes.json();
    const types = metaData.issueTypes || metaData.values || [];
    const standard = types.find((t) => !t.subtask) || types[0];
    if (standard) issueTypeId = standard.id;
  }

  const createIssue = async (summary, description, labels, assignCurrent = false) => {
    const payload = {
      fields: {
        project: { key: projectKey },
        summary,
        ...(issueTypeId ? { issuetype: { id: issueTypeId } } : { issuetype: { name: 'Task' } }),
        labels,
        ...(assignCurrent && currentAccountId
          ? { assignee: { accountId: currentAccountId } }
          : {}),
        description: {
          type: 'doc',
          version: 1,
          content: [
            {
              type: 'paragraph',
              content: [{ type: 'text', text: description }],
            },
          ],
        },
      },
    };
    const res = await callJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`Failed creating demo change record (${res.status}): ${txt}`);
    }
    return res.json();
  };

  const cveBlocker = await createIssue(
    'CVE-2026-8841 PCI Card-Vault HSM Key Rotation Vulnerability',
    'Unresolved cryptographic padding flaw affecting cardholder PAN tokenization endpoint.',
    ['pci', 'security', 'cve']
  );

  const nonCompliantChange = await createIssue(
    'PCI-DSS Cardholder Tokenization Endpoint Timeout Tuning (Prod)',
    'Adjust HSM socket timeout on live card vault cluster. Urgent hotfix pushed without UAT or backout notes.',
    ['pci', 'card-vault', 'regulated-prod'],
    true
  );

  // Post a self-approval comment by the implementer to demonstrate live SoD Violation detection!
  await callJira(route`/rest/api/3/issue/${nonCompliantChange.key}/comment`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      body: {
        type: 'doc',
        version: 1,
        content: [
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: 'LGTM, approved my own emergency hotfix for production deployment.',
              },
            ],
          },
        ],
      },
    }),
  });

  // Link CVE blocker -> nonCompliantChange
  const ltRes = await callJira(route`/rest/api/3/issueLinkType`, {
    headers: { Accept: 'application/json' },
  });
  let linkTypeName = 'Blocks';
  if (ltRes.ok) {
    const ltData = await ltRes.json();
    const types = ltData.issueLinkTypes || [];
    const blocks = types.find((t) => /block/i.test(t.name)) || types[0];
    if (blocks) linkTypeName = blocks.name;
  }
  await callJira(route`/rest/api/3/issueLink`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: { name: linkTypeName },
      inwardIssue: { key: cveBlocker.key },
      outwardIssue: { key: nonCompliantChange.key },
    }),
  });

  const wellDocumentedChange = await createIssue(
    'EU DORA SEPA Instant Settlement Circuit-Breaker Upgrade v4.2',
    'Staging UAT verified and integration tests passed. Backout plan: toggle feature flag sepa_cb_v42 off for instant <30s rollback.',
    ['dora', 'soc2', 'sepa-payments']
  );

  return {
    projectKey,
    createdKeys: [nonCompliantChange.key, cveBlocker.key, wellDocumentedChange.key],
    sodViolationIssue: nonCompliantChange.key,
    cleanCandidateIssue: wellDocumentedChange.key,
  };
}
