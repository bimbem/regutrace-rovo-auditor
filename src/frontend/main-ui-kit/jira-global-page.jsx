import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  BarChart,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  EmptyState,
  Heading,
  Inline,
  Label,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  Textfield,
} from '@forge/react';
import { invoke, NavigationTarget, router } from '@forge/bridge';

function verdictLozenge(verdict) {
  if (verdict === 'NON-COMPLIANT BLOCK') return 'removed';
  if (verdict === 'REMEDIATION REQUIRED') return 'moved';
  return 'success';
}

const ReguTraceGlobalPage = () => {
  const [dashboard, setDashboard] = useState(null);
  const [projectFilter, setProjectFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [seedMsg, setSeedMsg] = useState('');
  const [error, setError] = useState(null);

  const loadLedger = async (proj = '') => {
    setLoading(true);
    setError(null);
    try {
      const res = await invoke('getComplianceLedger', { projectKey: proj });
      setDashboard(res);
    } catch (err) {
      setError(err?.message || 'Failed to load ReguTrace Compliance Ledger.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLedger('');
  }, []);

  const handleSeed = async () => {
    setSeeding(true);
    setSeedMsg('');
    setError(null);
    try {
      const res = await invoke('seedRegulatedDemo', { projectKey: projectFilter });
      setDashboard(res.dashboard);
      setSeedMsg(
        `Seeded regulated FinTech audit scenario in project ${res.seeded.projectKey}: ${res.seeded.sodViolationIssue} (PCI self-approval SoD violation + open CVE blocker) and ${res.seeded.cleanCandidateIssue} (EU DORA SEPA dual-control candidate).`
      );
    } catch (err) {
      setError(err?.message || 'Unable to seed regulated FinTech scenario.');
    } finally {
      setSeeding(false);
    }
  };

  if (loading) {
    return (
      <Box padding="space.300">
        <Inline space="space.150" alignBlock="center">
          <Spinner size="large" />
          <Text>Auditing regulated change queue and verifying SHA-256 attestation hash chain...</Text>
        </Inline>
      </Box>
    );
  }

  const reports = dashboard?.reports || [];
  const seals = dashboard?.ledgerNewestFirst || [];
  const chain = dashboard?.chainVerification || { valid: true, checkedCount: 0 };

  const chartData = reports.slice(0, 10).map((r) => ({
    issue: r.issueKey,
    score: r.complianceScore,
    verdict: r.auditVerdict,
  }));

  const reportRows = reports.map((r) => ({
    key: r.issueKey,
    cells: [
      {
        key: 'issue',
        content: (
          <Button
            appearance="default"
            spacing="compact"
            iconAfter="shortcut"
            onClick={() =>
              router.open({ target: NavigationTarget.Issue, issueKey: r.issueKey })
            }
          >
            {r.issueKey}
          </Button>
        ),
      },
      { key: 'summary', content: <Text>{r.summary}</Text> },
      {
        key: 'score',
        content: (
          <Lozenge appearance={verdictLozenge(r.auditVerdict)} isBold>
            {`${r.complianceScore} / 100`}
          </Lozenge>
        ),
      },
      {
        key: 'verdict',
        content: (
          <Lozenge appearance={verdictLozenge(r.auditVerdict)}>
            {r.auditVerdict}
          </Lozenge>
        ),
      },
      {
        key: 'sod',
        content: (
          <Lozenge appearance={r.sod.passed ? 'success' : 'removed'}>
            {r.sod.sodStatus}
          </Lozenge>
        ),
      },
      {
        key: 'seal',
        content: r.existingSeal ? (
          <Lozenge appearance="new">{r.existingSeal.shortHash}</Lozenge>
        ) : (
          <Text>Unsealed</Text>
        ),
      },
    ],
  }));

  const sealRows = seals.map((s) => ({
    key: `${s.issueKey}-${s.sealHash}`,
    cells: [
      {
        key: 'issue',
        content: (
          <Button
            appearance="default"
            spacing="compact"
            iconAfter="shortcut"
            onClick={() =>
              router.open({ target: NavigationTarget.Issue, issueKey: s.issueKey })
            }
          >
            {s.issueKey}
          </Button>
        ),
      },
      {
        key: 'verdict',
        content: (
          <Lozenge appearance={verdictLozenge(s.auditVerdict)}>
            {`${s.auditVerdict} (${s.complianceScore}/100)`}
          </Lozenge>
        ),
      },
      { key: 'hash', content: <Lozenge appearance="new">{s.shortHash}</Lozenge> },
      { key: 'prev', content: <Text>{`${String(s.prevSealHash).slice(0, 14)}...`}</Text> },
      { key: 'by', content: <Text>{s.attesterName}</Text> },
      { key: 'at', content: <Text>{s.sealedAt.slice(0, 19).replace('T', ' ')}</Text> },
    ],
  }));

  const agentSpec = `Rovo Agent: ReguTrace Compliance Auditor (key: regutrace-auditor)
Frameworks: SOC 2 Type II (CC8.1) | PCI-DSS v4.0 (Req 6.3 & 6.5) | EU DORA (Art. 9.4(e) & Art. 17)

Agent Actions:
  1. audit-change-compliance (GET)    -> 5-control multi-framework readiness score (0-100)
  2. verify-sod              (GET)    -> Forensic self-approval & independent peer sign-off detector
  3. seal-attestation        (CREATE) -> SHA-256 hash-chained evidence packet in Forge Storage + Jira certificate
  4. scan-audit-queue        (GET)    -> Project-wide compliance & SoD violation sweep`;

  return (
    <Box padding="space.300">
      <Stack space="space.250">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Stack space="space.050">
            <Heading size="large">
              ReguTrace Rovo — Regulated FinTech Change-Control & Audit Ledger
            </Heading>
            <Text>
              Automated SOC 2 CC8.1, PCI-DSS v4.0 & EU DORA Separation-of-Duties verification with SHA-256 hash-chained attestation seals.
            </Text>
          </Stack>
          <ButtonGroup>
            <Button
              appearance="primary"
              isDisabled={seeding}
              onClick={handleSeed}
            >
              {seeding ? 'Seeding FinTech Changes...' : 'Seed Regulated FinTech Scenario'}
            </Button>
            <Button onClick={() => loadLedger(projectFilter)}>Refresh Audit</Button>
          </ButtonGroup>
        </Inline>

        {error && (
          <SectionMessage title="Audit Notice" appearance="error">
            <Text>{error}</Text>
          </SectionMessage>
        )}

        {seedMsg && (
          <SectionMessage title="Regulated Change Scenario Created" appearance="confirmation">
            <Text>{seedMsg}</Text>
          </SectionMessage>
        )}

        <SectionMessage
          title={`Audit Queue (${dashboard?.projectKey || 'ALL'}): ${
            dashboard?.totalAudited || 0
          } Changes | SHA-256 Ledger Integrity: ${
            chain.valid ? `VERIFIED (${chain.checkedCount} seals)` : 'TAMPER ALERT'
          }`}
          appearance={
            (dashboard?.counts?.nonCompliantBlock || 0) > 0 ? 'warning' : 'confirmation'
          }
        >
          <Inline space="space.150" alignBlock="center" shouldWrap>
            <Lozenge appearance="removed" isBold>
              {`NON-COMPLIANT BLOCK: ${dashboard?.counts?.nonCompliantBlock || 0}`}
            </Lozenge>
            <Lozenge appearance="removed">
              {`SoD Self-Approval Violations: ${dashboard?.counts?.sodViolations || 0}`}
            </Lozenge>
            <Lozenge appearance="moved" isBold>
              {`REMEDIATION REQUIRED: ${dashboard?.counts?.remediationRequired || 0}`}
            </Lozenge>
            <Lozenge appearance="success" isBold>
              {`AUDIT READY: ${dashboard?.counts?.auditReady || 0}`}
            </Lozenge>
          </Inline>
        </SectionMessage>

        <Inline space="space.100" alignBlock="end">
          <Box>
            <Label labelFor="regutrace-project-filter">Filter by Jira Project Key</Label>
            <Textfield
              id="regutrace-project-filter"
              placeholder="e.g. CLSD, KAN, FIN"
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
            />
          </Box>
          <Button onClick={() => loadLedger(projectFilter)}>Filter Queue</Button>
        </Inline>

        <Tabs id="regutrace-global-tabs">
          <TabList>
            <Tab>Regulated Change Queue</Tab>
            <Tab>SHA-256 Attestation Chain</Tab>
            <Tab>Rovo Auditor Agent Spec</Tab>
          </TabList>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              {reports.length === 0 ? (
                <EmptyState
                  header="No regulated change tickets audited yet"
                  description="Click 'Seed Regulated FinTech Scenario' to generate a live PCI card-vault SoD violation ticket and an EU DORA SEPA settlement ticket."
                  primaryAction={
                    <Button
                      appearance="primary"
                      isDisabled={seeding}
                      onClick={handleSeed}
                    >
                      Seed Regulated FinTech Scenario
                    </Button>
                  }
                />
              ) : (
                <Stack space="space.250">
                  <BarChart
                    title="Change Compliance Readiness Scores (0-100)"
                    subtitle="Scores < 55 or SoD violations trigger NON-COMPLIANT BLOCK"
                    height={270}
                    data={chartData}
                    xAccessor="issue"
                    yAccessor="score"
                    colorAccessor="verdict"
                  />
                  <DynamicTable
                    head={{
                      cells: [
                        { key: 'issue', content: 'Change Ticket' },
                        { key: 'summary', content: 'Summary' },
                        { key: 'score', content: 'Compliance Score' },
                        { key: 'verdict', content: 'Audit Verdict' },
                        { key: 'sod', content: 'Separation of Duties' },
                        { key: 'seal', content: 'SHA-256 Seal' },
                      ],
                    }}
                    rows={reportRows}
                  />
                </Stack>
              )}
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              {sealRows.length === 0 ? (
                <SectionMessage
                  title="No SHA-256 Attestation Seals Recorded Yet"
                  appearance="information"
                >
                  <Text>
                    Open any Jira issue panel (SHA-256 Evidence Seal tab) or ask the ReguTrace Compliance Auditor Rovo Agent to seal your first hash-chained attestation packet.
                  </Text>
                </SectionMessage>
              ) : (
                <DynamicTable
                  head={{
                    cells: [
                      { key: 'issue', content: 'Change Ticket' },
                      { key: 'verdict', content: 'Attested Verdict' },
                      { key: 'hash', content: 'SHA-256 Digest' },
                      { key: 'prev', content: 'Chained Prev Hash' },
                      { key: 'by', content: 'Attester' },
                      { key: 'at', content: 'Sealed (UTC)' },
                    ],
                  }}
                  rows={sealRows}
                />
              )}
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.150">
                <Heading size="medium">ReguTrace Rovo Agent Architecture</Heading>
                <Text>
                  Built specifically for regulated banking, payments, fintech, and critical infrastructure change management under SOC 2, PCI-DSS v4.0, and EU DORA.
                </Text>
                <CodeBlock language="yaml" text={agentSpec} />
              </Stack>
            </Box>
          </TabPanel>
        </Tabs>
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <ReguTraceGlobalPage />
  </React.StrictMode>
);
