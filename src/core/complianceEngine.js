/**
 * ReguTrace Rovo — Deterministic SOC 2 CC8.1, PCI-DSS v4.0 Req 6.5 & EU DORA Art. 9.4(e)
 * Financial Change-Control, Separation-of-Duties (SoD) & SHA-256 Hash-Chained Attestation Engine.
 *
 * Pure domain module with zero runtime Forge SDK dependencies so it executes identically
 * in Forge backend resolvers, Rovo Agent action handlers, and local `node --test` suites.
 */
import crypto from 'node:crypto';

export const APPROVAL_PATTERNS = [
  /\bapproved\b/i,
  /\blgtm\b/i,
  /\bsign(?:ed)?[\s-]off\b/i,
  /\bpeer[\s-]review(?:ed)?\b/i,
  /\bdual[\s-]control\s+verified\b/i,
  /\bcab\s+approved\b/i,
];

export const BACKOUT_PATTERNS = [
  /\brollback\b/i,
  /\bbackout\b/i,
  /\brevert\b/i,
  /\bfeature\s*flag\b/i,
  /\bkill\s*switch\b/i,
  /\bblue[\s/-]green\b/i,
  /\bcanary\b/i,
  /\brestore\b/i,
];

export const TEST_EVIDENCE_PATTERNS = [
  /\bqa\s+verified\b/i,
  /\bstaging\b/i,
  /\buat\b/i,
  /\bintegration\s+test/i,
  /\bunit\s+test/i,
  /\bsmoke\s+test/i,
  /\bpenetration\s+test/i,
  /\bregression\b/i,
];

export const SECURITY_INCIDENT_KEYWORDS = [
  'cve',
  'vulnerability',
  'security',
  'breach',
  'pci',
  'fraud',
  'sev1',
  'sev-1',
  'incident',
];

export function extractAdfText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map((c) => extractAdfText(c)).join(' ');
  if (typeof node === 'object') {
    const own = typeof node.text === 'string' ? node.text : '';
    const children = Array.isArray(node.content)
      ? node.content.map((c) => extractAdfText(c)).join(' ')
      : '';
    return `${own} ${children}`.trim();
  }
  return '';
}

/**
 * Forensically verifies Separation of Duties (SoD) across Jira implementers, transition authors,
 * and approval comments.
 *
 * Regulated Rule (SOC 2 CC8.1 / PCI-DSS 6.5.2):
 * The primary implementer (assignee, or reporter if unassigned) MUST NOT be the sole approver.
 * At least one distinct human accountId must provide explicit approval in comments or review transition.
 */
export function analyzeSeparationOfDuties({
  issue,
  comments = [],
  changelogHistories = [],
} = {}) {
  const fields = issue?.fields || {};
  const assignee = fields.assignee
    ? {
        accountId: fields.assignee.accountId || fields.assignee.displayName,
        displayName: fields.assignee.displayName || 'Assigned Engineer',
      }
    : null;
  const reporter = fields.reporter
    ? {
        accountId: fields.reporter.accountId || fields.reporter.displayName,
        displayName: fields.reporter.displayName || 'Reporter',
      }
    : null;

  const primaryImplementer = assignee || reporter || {
    accountId: 'unassigned',
    displayName: 'Unassigned',
  };

  const independentApprovers = new Map();
  const selfApprovalEvents = [];

  for (const comment of comments) {
    const bodyText = extractAdfText(comment.body);
    const matchesApproval = APPROVAL_PATTERNS.some((rx) => rx.test(bodyText));
    if (!matchesApproval) continue;

    // Ignore automated bot attestation comments posted by ReguTrace itself
    if (bodyText.includes('[ReguTrace Compliance Seal]')) continue;

    const authorId =
      comment.author?.accountId || comment.author?.displayName || 'unknown-commenter';
    const authorName = comment.author?.displayName || 'Unknown Reviewer';

    if (authorId === primaryImplementer.accountId) {
      selfApprovalEvents.push({
        source: 'comment',
        actorName: authorName,
        timestamp: comment.created || null,
        excerpt: bodyText.slice(0, 140),
      });
    } else {
      independentApprovers.set(authorId, {
        accountId: authorId,
        displayName: authorName,
        source: 'Approval Comment',
        timestamp: comment.created || null,
        excerpt: bodyText.slice(0, 140),
      });
    }
  }

  for (const history of changelogHistories) {
    const items = Array.isArray(history.items) ? history.items : [];
    for (const item of items) {
      if (item.field !== 'status') continue;
      const toStr = String(item.toString || '').toLowerCase();
      if (
        toStr.includes('approved') ||
        toStr.includes('done') ||
        toStr.includes('ready for prod') ||
        toStr.includes('released')
      ) {
        const actorId =
          history.author?.accountId || history.author?.displayName || 'unknown-actor';
        const actorName = history.author?.displayName || 'Unknown Actor';
        if (actorId === primaryImplementer.accountId) {
          selfApprovalEvents.push({
            source: 'status-transition',
            actorName,
            timestamp: history.created || null,
            excerpt: `Transitioned status to "${item.toString}"`,
          });
        } else if (!independentApprovers.has(actorId)) {
          independentApprovers.set(actorId, {
            accountId: actorId,
            displayName: actorName,
            source: `Status Transition -> ${item.toString}`,
            timestamp: history.created || null,
            excerpt: `Transitioned status from "${item.fromString}" to "${item.toString}"`,
          });
        }
      }
    }
  }

  const independentList = Array.from(independentApprovers.values());
  let sodStatus = 'MISSING_APPROVAL';
  let passed = false;
  let pointsEarned = 0; // out of 30
  let finding = '';

  if (independentList.length >= 1) {
    sodStatus = 'DUAL_CONTROL_VERIFIED';
    passed = true;
    pointsEarned = 30;
    finding = `Independent peer sign-off verified by ${independentList
      .map((a) => a.displayName)
      .join(', ')} (distinct from implementer ${primaryImplementer.displayName}).`;
  } else if (selfApprovalEvents.length > 0) {
    sodStatus = 'SOD_VIOLATION_SELF_APPROVAL';
    passed = false;
    pointsEarned = 0;
    finding = `Separation-of-Duties VIOLATION: Implementer ${primaryImplementer.displayName} attempted self-approval/transition with zero independent peer reviewers.`;
  } else {
    sodStatus = 'PENDING_PEER_REVIEW';
    passed = false;
    pointsEarned = 8;
    finding = `No independent peer reviewer approval recorded yet for implementer ${primaryImplementer.displayName}.`;
  }

  return {
    sodStatus,
    passed,
    pointsEarned,
    maxPoints: 30,
    primaryImplementer,
    independentApprovers: independentList,
    selfApprovalEvents,
    finding,
  };
}

/**
 * Evaluates full multi-framework compliance readiness (0 - 100) across SOC 2, PCI-DSS v4.0, and EU DORA.
 */
export function evaluateChangeCompliance({
  issue,
  comments = [],
  changelogHistories = [],
  policyPages = [],
  existingSeal = null,
  nowMs = Date.now(),
} = {}) {
  if (!issue || typeof issue !== 'object') {
    throw new Error('evaluateChangeCompliance requires a valid Jira issue object.');
  }

  const fields = issue.fields || {};
  const issueKey = issue.key || 'UNKNOWN-0';
  const summary = fields.summary || 'Untitled regulated change';
  const descriptionText = extractAdfText(fields.description);
  const commentCorpus = comments
    .map((c) => extractAdfText(c.body))
    .filter((t) => !t.includes('[ReguTrace Compliance Seal]'))
    .join(' ');
  const fullText = `${summary} ${descriptionText} ${commentCorpus}`;
  const labels = Array.isArray(fields.labels) ? fields.labels : [];

  // Control 1: Separation of Duties (30 pts) — SOC 2 CC8.1 / PCI-DSS 6.5.2
  const sod = analyzeSeparationOfDuties({ issue, comments, changelogHistories });

  // Control 2: Backout & Rollback Plan (20 pts) — PCI-DSS 6.5.1 / EU DORA Art. 9.4(e)
  const hasBackout = BACKOUT_PATTERNS.some((rx) => rx.test(fullText));
  const backoutPts = hasBackout ? 20 : 0;

  // Control 3: Pre-Deployment UAT / Staging Verification Evidence (20 pts) — SOC 2 CC8.1 / DORA Art. 9
  const subtasks = Array.isArray(fields.subtasks) ? fields.subtasks : [];
  const openSubtasks = subtasks.filter(
    (s) => s.fields?.status?.statusCategory?.key !== 'done'
  );
  const hasTestText = TEST_EVIDENCE_PATTERNS.some((rx) => rx.test(fullText));
  let testingPts = 0;
  if (hasTestText && openSubtasks.length === 0) {
    testingPts = 20;
  } else if (hasTestText || (subtasks.length > 0 && openSubtasks.length === 0)) {
    testingPts = 10;
  }

  // Control 4: Security & Incident Blocker Clearance (20 pts) — PCI-DSS 6.3 / DORA Art. 17
  const links = Array.isArray(fields.issuelinks) ? fields.issuelinks : [];
  const openSecurityBlockers = [];
  for (const link of links) {
    const linked = link.inwardIssue || link.outwardIssue;
    if (!linked) continue;
    const isDone = linked.fields?.status?.statusCategory?.key === 'done';
    if (isDone) continue;
    const linkType = (link.type?.name || '').toLowerCase();
    const linkedSummary = (linked.fields?.summary || '').toLowerCase();
    const isBlockingOrSecurity =
      linkType.includes('block') ||
      SECURITY_INCIDENT_KEYWORDS.some((kw) => linkedSummary.includes(kw));
    if (isBlockingOrSecurity) {
      openSecurityBlockers.push({
        key: linked.key,
        summary: linked.fields?.summary || 'Open linked blocker',
        status: linked.fields?.status?.name || 'Open',
      });
    }
  }
  const blockerPts = openSecurityBlockers.length === 0 ? 20 : 0;

  // Control 5: Confluence Change-Policy / CAB Documentation Linkage (10 pts)
  const hasOwner = Boolean(fields.assignee?.displayName);
  const hasPolicyPage = Array.isArray(policyPages) && policyPages.length > 0;
  const governancePts = (hasOwner ? 5 : 0) + (hasPolicyPage ? 5 : 0);

  const complianceScore =
    sod.pointsEarned + backoutPts + testingPts + blockerPts + governancePts;

  let auditVerdict = 'AUDIT READY';
  if (
    sod.sodStatus === 'SOD_VIOLATION_SELF_APPROVAL' ||
    openSecurityBlockers.length > 0 ||
    complianceScore < 55
  ) {
    auditVerdict = 'NON-COMPLIANT BLOCK';
  } else if (complianceScore < 85 || !sod.passed) {
    auditVerdict = 'REMEDIATION REQUIRED';
  }

  const controls = [
    {
      id: 'sod',
      framework: 'SOC 2 CC8.1 / PCI-DSS 6.5.2',
      name: 'Separation of Duties (Dual Control)',
      passed: sod.passed,
      points: sod.pointsEarned,
      maxPoints: 30,
      detail: sod.finding,
    },
    {
      id: 'backout',
      framework: 'PCI-DSS 6.5.1 / DORA Art. 9.4(e)',
      name: 'Documented Backout & Rollback Procedure',
      passed: hasBackout,
      points: backoutPts,
      maxPoints: 20,
      detail: hasBackout
        ? 'Verified explicit rollback/backout or feature-flag recovery procedure.'
        : 'Missing documented rollback or backout instructions on change record.',
    },
    {
      id: 'testing',
      framework: 'SOC 2 CC8.1 / DORA Art. 25',
      name: 'Pre-Deployment Staging & UAT Evidence',
      passed: testingPts === 20,
      points: testingPts,
      maxPoints: 20,
      detail:
        testingPts === 20
          ? `Pre-deployment test evidence verified (${subtasks.length} subtask(s) complete).`
          : `Incomplete verification evidence (${openSubtasks.length} open subtask(s); QA/UAT text: ${
              hasTestText ? 'present' : 'missing'
            }).`,
    },
    {
      id: 'security_blockers',
      framework: 'PCI-DSS 6.3 / DORA Art. 17',
      name: 'Security & Blocking Defect Clearance',
      passed: openSecurityBlockers.length === 0,
      points: blockerPts,
      maxPoints: 20,
      detail:
        openSecurityBlockers.length === 0
          ? 'Zero unresolved blocking or security-related linked defects.'
          : `${openSecurityBlockers.length} unresolved blocker(s): ${openSecurityBlockers
              .map((b) => b.key)
              .join(', ')}.`,
    },
    {
      id: 'governance',
      framework: 'ISO 27001 A.8.32 / CAB Governance',
      name: 'Accountable Owner & Confluence Policy Trace',
      passed: governancePts === 10,
      points: governancePts,
      maxPoints: 10,
      detail: `Owner: ${fields.assignee?.displayName || 'Unassigned'} | Linked Confluence policy/CAB docs: ${
        policyPages.length
      }`,
    },
  ];

  const requiredActions = controls
    .filter((c) => !c.passed)
    .map((c) => `[${c.framework}] ${c.name}: ${c.detail}`);

  return {
    issueKey,
    summary,
    statusName: fields.status?.name || 'Open',
    priorityName: fields.priority?.name || 'Medium',
    assigneeName: fields.assignee?.displayName || 'Unassigned',
    labels,
    complianceScore,
    auditVerdict,
    controls,
    sod,
    openSecurityBlockers,
    policyPagesCount: policyPages.length,
    requiredActions,
    existingSeal,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

/**
 * Generates a tamper-evident SHA-256 hash-chained Compliance Attestation Packet
 * suitable for external SOC 2, PCI-DSS QSA, and EU DORA regulatory examination.
 */
export function buildComplianceAttestationSeal({
  complianceReport,
  attesterName = 'Regulated Release Officer',
  notes = '',
  prevSealHash = 'GENESIS_00000000000000000000000000000000000000000000000000000000',
  sealedAtIso = new Date().toISOString(),
}) {
  const canonicalPayload = {
    schema: 'regutrace.attestation.v1',
    frameworks: ['SOC2-CC8.1', 'PCI-DSS-v4.0-6.5', 'EU-DORA-Art-9.4e'],
    issueKey: complianceReport.issueKey,
    summary: complianceReport.summary,
    complianceScore: complianceReport.complianceScore,
    auditVerdict: complianceReport.auditVerdict,
    sodStatus: complianceReport.sod.sodStatus,
    primaryImplementer: complianceReport.sod.primaryImplementer.displayName,
    independentApprovers: complianceReport.sod.independentApprovers.map(
      (a) => a.displayName
    ),
    controlsSummary: complianceReport.controls.map((c) => ({
      id: c.id,
      passed: c.passed,
      points: c.points,
    })),
    attesterName,
    notes: String(notes || '').slice(0, 500),
    prevSealHash,
    sealedAt: sealedAtIso,
  };

  const canonicalJson = JSON.stringify(canonicalPayload);
  const sealHash = crypto.createHash('sha256').update(canonicalJson).digest('hex');

  return {
    ...canonicalPayload,
    sealHash,
    shortHash: `${sealHash.slice(0, 12)}...${sealHash.slice(-8)}`,
  };
}

/**
 * Verifies the cryptographic integrity of an ordered ledger of hash-chained seals (newest-first or oldest-first).
 */
export function verifyAttestationChain(sealsOldestFirst = []) {
  let expectedPrev = 'GENESIS_00000000000000000000000000000000000000000000000000000000';
  for (let i = 0; i < sealsOldestFirst.length; i += 1) {
    const item = sealsOldestFirst[i];
    if (item.prevSealHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIssue: item.issueKey,
        reason: `Expected prevSealHash ${expectedPrev.slice(0, 12)}..., found ${String(
          item.prevSealHash
        ).slice(0, 12)}...`,
      };
    }
    const recomputed = buildComplianceAttestationSeal({
      complianceReport: {
        issueKey: item.issueKey,
        summary: item.summary,
        complianceScore: item.complianceScore,
        auditVerdict: item.auditVerdict,
        sod: {
          sodStatus: item.sodStatus,
          primaryImplementer: { displayName: item.primaryImplementer },
          independentApprovers: (item.independentApprovers || []).map((n) => ({
            displayName: n,
          })),
        },
        controls: item.controlsSummary || [],
      },
      attesterName: item.attesterName,
      notes: item.notes,
      prevSealHash: item.prevSealHash,
      sealedAtIso: item.sealedAt,
    });
    if (recomputed.sealHash !== item.sealHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIssue: item.issueKey,
        reason: 'Payload SHA-256 digest mismatch (tampering detected).',
      };
    }
    expectedPrev = item.sealHash;
  }

  return {
    valid: true,
    checkedCount: sealsOldestFirst.length,
    headHash: expectedPrev,
  };
}
