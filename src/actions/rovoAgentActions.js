import {
  auditIssueComplianceLive,
  scanAuditReadinessQueueLive,
  sealComplianceAttestationLive,
  verifySoDLive,
} from '../services/regutraceService.js';

export async function auditChangeComplianceAction(payload) {
  const issueKey = String(payload?.issueKey || '').trim().toUpperCase();
  if (!issueKey) {
    return { error: 'Missing required input: issueKey (for example, "FIN-12").' };
  }
  return auditIssueComplianceLive(issueKey);
}

export async function verifySeparationOfDutiesAction(payload) {
  const issueKey = String(payload?.issueKey || '').trim().toUpperCase();
  if (!issueKey) {
    return { error: 'Missing required input: issueKey.' };
  }
  return verifySoDLive(issueKey);
}

export async function sealComplianceAttestationAction(payload) {
  const issueKey = String(payload?.issueKey || '').trim().toUpperCase();
  const notes = String(payload?.notes || '').trim();
  if (!issueKey) {
    return { error: 'Missing required input: issueKey.' };
  }
  return sealComplianceAttestationLive({
    issueKey,
    notes,
    postJiraCertificate: true,
  });
}

export async function scanAuditReadinessQueueAction(payload) {
  const projectKey = String(payload?.projectKey || '').trim().toUpperCase();
  const limit = Number(payload?.limit) || 10;
  return scanAuditReadinessQueueLive(projectKey, limit);
}
