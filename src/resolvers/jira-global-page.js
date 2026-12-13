import Resolver from '@forge/resolver';
import {
  scanAuditReadinessQueueLive,
  seedRegulatedFintechScenario,
} from '../services/regutraceService.js';

const resolver = new Resolver();

resolver.define('getComplianceLedger', async (req) => {
  const projectKey = String(req?.payload?.projectKey || '').trim().toUpperCase();
  return scanAuditReadinessQueueLive(projectKey, 15);
});

resolver.define('seedRegulatedDemo', async (req) => {
  const projectKey = String(req?.payload?.projectKey || '').trim().toUpperCase();
  const seeded = await seedRegulatedFintechScenario(projectKey);
  const dashboard = await scanAuditReadinessQueueLive(seeded.projectKey, 15);
  return {
    seeded,
    dashboard,
  };
});

export const handler = resolver.getDefinitions();
