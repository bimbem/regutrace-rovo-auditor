import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeSeparationOfDuties,
  buildComplianceAttestationSeal,
  evaluateChangeCompliance,
  verifyAttestationChain,
} from '../src/core/complianceEngine.js';

const NOW = Date.parse('2026-12-11T10:30:00Z');

test('analyzeSeparationOfDuties flags self-approval violation when implementer approves own change', () => {
  const issue = {
    key: 'FIN-101',
    fields: {
      assignee: { accountId: 'eng-1', displayName: 'Alice Author' },
    },
  };
  const comments = [
    {
      author: { accountId: 'eng-1', displayName: 'Alice Author' },
      created: '2026-12-11T09:00:00Z',
      body: 'LGTM, approved for production payment cutover!',
    },
  ];

  const sod = analyzeSeparationOfDuties({ issue, comments, changelogHistories: [] });
  assert.equal(sod.passed, false);
  assert.equal(sod.sodStatus, 'SOD_VIOLATION_SELF_APPROVAL');
  assert.equal(sod.pointsEarned, 0);
  assert.equal(sod.selfApprovalEvents.length, 1);
});

test('evaluateChangeCompliance awards AUDIT READY (100/100) when dual control, rollback, UAT, and policy checks pass', () => {
  const issue = {
    key: 'FIN-202',
    fields: {
      summary: 'SEPA Instant Settlement Limits Update v3.4',
      description:
        'Staging UAT and integration tests passed. Backout plan: revert feature flag sepa_limits_v34 within 60 seconds.',
      status: { name: 'Ready for Prod' },
      priority: { name: 'High' },
      assignee: { accountId: 'eng-1', displayName: 'Alice Author' },
      issuelinks: [],
      subtasks: [
        {
          key: 'FIN-203',
          fields: { status: { statusCategory: { key: 'done' } } },
        },
      ],
    },
  };
  const comments = [
    {
      author: { accountId: 'sec-9', displayName: 'Bob Principal Reviewer' },
      created: '2026-12-11T10:00:00Z',
      body: 'Peer-reviewed and CAB approved after verifying staging UAT logs.',
    },
  ];

  const report = evaluateChangeCompliance({
    issue,
    comments,
    changelogHistories: [],
    policyPages: [{ id: '9001', title: 'Banking Change Control Policy' }],
    nowMs: NOW,
  });

  assert.equal(report.complianceScore, 100);
  assert.equal(report.auditVerdict, 'AUDIT READY');
  assert.equal(report.sod.passed, true);
  assert.equal(report.requiredActions.length, 0);
});

test('buildComplianceAttestationSeal and verifyAttestationChain detect tampering in SHA-256 ledger', () => {
  const mockReportA = {
    issueKey: 'FIN-1',
    summary: 'Wire cutoff adjustment',
    complianceScore: 95,
    auditVerdict: 'AUDIT READY',
    sod: {
      sodStatus: 'DUAL_CONTROL_VERIFIED',
      primaryImplementer: { displayName: 'Alice' },
      independentApprovers: [{ displayName: 'Bob' }],
    },
    controls: [{ id: 'sod', passed: true, points: 30 }],
  };

  const seal1 = buildComplianceAttestationSeal({
    complianceReport: mockReportA,
    attesterName: 'Chief Compliance Officer',
    notes: 'Q4 SOC2 Release 1',
    sealedAtIso: '2026-12-11T10:00:00.000Z',
  });

  const seal2 = buildComplianceAttestationSeal({
    complianceReport: { ...mockReportA, issueKey: 'FIN-2' },
    attesterName: 'Chief Compliance Officer',
    notes: 'Q4 SOC2 Release 2',
    prevSealHash: seal1.sealHash,
    sealedAtIso: '2026-12-11T10:05:00.000Z',
  });

  const validCheck = verifyAttestationChain([seal1, seal2]);
  assert.equal(validCheck.valid, true);
  assert.equal(validCheck.checkedCount, 2);

  // Tamper with complianceScore in seal1 and verify tampering is caught
  const tampered = [{ ...seal1, complianceScore: 100 }, seal2];
  const invalidCheck = verifyAttestationChain(tampered);
  assert.equal(invalidCheck.valid, false);
  assert.equal(invalidCheck.brokenAtIssue, 'FIN-1');
});
