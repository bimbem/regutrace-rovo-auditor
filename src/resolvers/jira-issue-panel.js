import Resolver from '@forge/resolver';
import {
  auditIssueComplianceLive,
  sealComplianceAttestationLive,
  scanAuditReadinessQueueLive,
  seedRegulatedFintechScenario,
} from '../services/regutraceService.js';

const resolver = new Resolver();

resolver.define('getIssueCompliance', async (req) => {
  const issueKey =
    req?.payload?.issueKey ||
    req?.context?.extension?.issue?.key;
  if (!issueKey) {
    throw new Error('No Jira issue key found in panel context.');
  }
  return auditIssueComplianceLive(issueKey);
});

resolver.define('sealIssueAttestation', async (req) => {
  const issueKey =
    req?.payload?.issueKey ||
    req?.context?.extension?.issue?.key;
  const notes = req?.payload?.notes || '';
  const sealed = await sealComplianceAttestationLive({
    issueKey,
    notes,
    postJiraCertificate: true,
  });
  const updatedReport = await auditIssueComplianceLive(issueKey);
  return {
    sealed,
    report: updatedReport,
  };
});

resolver.define('getComplianceLedger', async (req) => {
  const projectKey = String(req?.payload?.projectKey || '').trim().toUpperCase();
  return scanAuditReadinessQueueLive(projectKey, 15);
});

resolver.define('seedRegulatedDemo', async (req) => {
  const projectKey = String(req?.payload?.projectKey || '').trim().toUpperCase();
  const seeded = await seedRegulatedFintechScenario(projectKey);
  const dashboard = await scanAuditReadinessQueueLive(seeded.projectKey, 15);
  return { seeded, dashboard };
});

export const handler = resolver.getDefinitions();
