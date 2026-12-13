import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  Heading,
  HelperMessage,
  HorizontalBarChart,
  Inline,
  Label,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
} from '@forge/react';
import { invoke, NavigationTarget, router } from '@forge/bridge';

function verdictLozenge(verdict) {
  if (verdict === 'NON-COMPLIANT BLOCK') return 'removed';
  if (verdict === 'REMEDIATION REQUIRED') return 'moved';
  return 'success';
}

function verdictBanner(verdict) {
  if (verdict === 'NON-COMPLIANT BLOCK') return 'error';
  if (verdict === 'REMEDIATION REQUIRED') return 'warning';
  return 'confirmation';
}

const ReguTraceIssuePanel = () => {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [sealing, setSealing] = useState(false);
  const [notes, setNotes] = useState('');
  const [sealBanner, setSealBanner] = useState('');
  const [error, setError] = useState(null);
  const [queue, setQueue] = useState(null);
  const [queueBusy, setQueueBusy] = useState(false);
  const [queueMsg, setQueueMsg] = useState('');

  const loadQueue = async () => {
    setQueueBusy(true);
    try { setQueue(await invoke('getComplianceLedger', {})); } catch (e) { setQueueMsg(e?.message || 'Queue scan failed'); } finally { setQueueBusy(false); }
  };
  const seedQueue = async () => {
    setQueueBusy(true);
    setQueueMsg('');
    try {
      const r = await invoke('seedRegulatedDemo', {});
      setQueue(r.dashboard);
      setQueueMsg(`Seeded: ${r.seeded.sodViolationIssue} (PCI SoD violation + CVE blocker), ${r.seeded.cleanCandidateIssue} (DORA candidate)`);
    } catch (e) { setQueueMsg(e?.message || 'Seeding failed'); } finally { setQueueBusy(false); }
  };

  const loadCompliance = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await invoke('getIssueCompliance');
      setReport(res);
    } catch (err) {
      setError(err?.message || 'Unable to run ReguTrace compliance audit.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCompliance();
  }, []);

  const handleSeal = async () => {
    if (!report) return;
    setSealing(true);
    setSealBanner('');
    try {
      const res = await invoke('sealIssueAttestation', {
        issueKey: report.issueKey,
        notes,
      });
      setReport(res.report);
      setNotes('');
      setSealBanner(
        `SHA-256 Attestation Packet Sealed (${res.sealed.seal.shortHash}) | Hash Chain Valid: ${
          res.sealed.chainStatus.valid ? 'VERIFIED' : 'CHECK REQUIRED'
        }`
      );
    } catch (err) {
      setError(err?.message || 'Failed to seal SHA-256 compliance attestation.');
    } finally {
      setSealing(false);
    }
  };

  if (loading) {
    return (
      <Inline space="space.100" alignBlock="center">
        <Spinner size="medium" />
        <Text>Running SOC 2 CC8.1, PCI-DSS v4.0 & EU DORA Separation-of-Duties audit...</Text>
      </Inline>
    );
  }

  if (error) {
    return (
      <Stack space="space.150">
        <SectionMessage title="ReguTrace Audit Error" appearance="error">
          <Text>{error}</Text>
        </SectionMessage>
        <Button onClick={loadCompliance}>Retry Compliance Audit</Button>
      </Stack>
    );
  }

  if (!report) return null;

  const chartData = report.controls.map((c) => ({
    control: c.name,
    points: c.points,
    status: c.passed ? 'Compliant' : 'Gap Detected',
  }));

  const controlRows = report.controls.map((c) => ({
    key: c.id,
    cells: [
      { key: 'fw', content: <Lozenge appearance="new">{c.framework}</Lozenge> },
      { key: 'name', content: <Strong>{c.name}</Strong> },
      {
        key: 'status',
        content: (
          <Lozenge appearance={c.passed ? 'success' : 'removed'} isBold>
            {c.passed ? `PASS (${c.points}/${c.maxPoints})` : `GAP (${c.points}/${c.maxPoints})`}
          </Lozenge>
        ),
      },
      { key: 'detail', content: <Text>{c.detail}</Text> },
    ],
  }));

  const approverRows = (report.sod?.independentApprovers || []).map((app, i) => ({
    key: `${app.accountId}-${i}`,
    cells: [
      { key: 'who', content: <Strong>{app.displayName}</Strong> },
      { key: 'src', content: <Lozenge appearance="success">{app.source}</Lozenge> },
      { key: 'excerpt', content: <Text>{app.excerpt}</Text> },
    ],
  }));

  const violationRows = (report.sod?.selfApprovalEvents || []).map((ev, i) => ({
    key: `self-${i}`,
    cells: [
      { key: 'who', content: <Strong>{ev.actorName}</Strong> },
      { key: 'src', content: <Lozenge appearance="removed">{`SELF-${ev.source.toUpperCase()}`}</Lozenge> },
      { key: 'excerpt', content: <Text>{ev.excerpt}</Text> },
    ],
  }));

  const rovoAgentPrompt = `# Open Rovo Chat -> Select "ReguTrace Compliance Auditor" and ask:
"Audit ${report.issueKey} against SOC 2 CC8.1, PCI-DSS 6.5, and EU DORA Art. 9.4(e).
Verify Separation of Duties, list any self-approval or security blockers, and if compliant, seal a SHA-256 attestation packet."`;

  return (
    <Stack space="space.200">
      <SectionMessage
        title={`Compliance Score: ${report.complianceScore} / 100 — ${report.auditVerdict}`}
        appearance={verdictBanner(report.auditVerdict)}
      >
        <Stack space="space.100">
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Lozenge appearance={verdictLozenge(report.auditVerdict)} isBold>
              {report.auditVerdict}
            </Lozenge>
            <Lozenge appearance={report.sod.passed ? 'success' : 'removed'}>
              {`SoD: ${report.sod.sodStatus}`}
            </Lozenge>
            <Lozenge appearance="new">SOC 2 + PCI-DSS v4.0 + EU DORA</Lozenge>
          </Inline>
          <ProgressBar
            ariaLabel="Regulated change compliance readiness"
            value={Math.min(1, Math.max(0, report.complianceScore / 100))}
          />
          {report.existingSeal ? (
            <Text>
              <Strong>Active SHA-256 Seal:</Strong>{' '}
              {`${report.existingSeal.shortHash} by ${report.existingSeal.attesterName} (${report.existingSeal.sealedAt.slice(
                0,
                19
              )}Z)`}
            </Text>
          ) : (
            <Text>Unsealed change record — generate a SHA-256 attestation packet before production cutover.</Text>
          )}
        </Stack>
      </SectionMessage>

      <Tabs id="regutrace-issue-tabs">
        <TabList>
          <Tab>Regulatory Controls</Tab>
          <Tab>
            Separation of Duties{' '}
            <Badge appearance={report.sod.passed ? 'added' : 'important'}>
              {report.sod.independentApprovers.length}
            </Badge>
          </Tab>
          <Tab>SHA-256 Evidence Seal</Tab>
          <Tab>Rovo Auditor Agent</Tab>
          <Tab>Audit Queue</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.200">
              <HorizontalBarChart
                title="Multi-Framework Control Score Breakdown"
                subtitle="SOC 2 CC8.1, PCI-DSS v4.0 Req 6.5 & EU DORA Art. 9.4(e)"
                height={230}
                data={chartData}
                xAccessor="control"
                yAccessor="points"
                colorAccessor="status"
              />
              <DynamicTable
                head={{
                  cells: [
                    { key: 'fw', content: 'Clause' },
                    { key: 'name', content: 'Control' },
                    { key: 'status', content: 'Status' },
                    { key: 'detail', content: 'Forensic Evidence' },
                  ],
                }}
                rows={controlRows}
              />
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <SectionMessage
                title={`Dual-Control Verdict: ${report.sod.sodStatus}`}
                appearance={report.sod.passed ? 'confirmation' : 'error'}
              >
                <Text>
                  <Strong>Primary Implementer:</Strong>{' '}
                  {`${report.sod.primaryImplementer.displayName} — ${report.sod.finding}`}
                </Text>
              </SectionMessage>

              {violationRows.length > 0 && (
                <Stack space="space.075">
                  <Heading size="small">Detected Self-Approval Violations</Heading>
                  <DynamicTable
                    head={{
                      cells: [
                        { key: 'who', content: 'Actor' },
                        { key: 'src', content: 'Violation Type' },
                        { key: 'excerpt', content: 'Audit Trail Excerpt' },
                      ],
                    }}
                    rows={violationRows}
                  />
                </Stack>
              )}

              {approverRows.length > 0 && (
                <Stack space="space.075">
                  <Heading size="small">Verified Independent Peer Approvers</Heading>
                  <DynamicTable
                    head={{
                      cells: [
                        { key: 'who', content: 'Reviewer' },
                        { key: 'src', content: 'Source' },
                        { key: 'excerpt', content: 'Evidence' },
                      ],
                    }}
                    rows={approverRows}
                  />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              {sealBanner && (
                <SectionMessage title="Cryptographic Seal Recorded" appearance="confirmation">
                  <Text>{sealBanner}</Text>
                </SectionMessage>
              )}

              <Label labelFor="attestation-notes">
                Compliance Officer / CAB Attestation Notes
              </Label>
              <TextArea
                id="attestation-notes"
                placeholder="Document CAB meeting ticket reference, compensating controls, or external QSA exam batch..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
              <HelperMessage>
                Computes a deterministic SHA-256 digest chained to the previous site attestation hash in Forge Storage and posts a formal certificate comment on {report.issueKey}.
              </HelperMessage>
              <ButtonGroup>
                <Button
                  appearance="primary"
                  isDisabled={sealing}
                  onClick={handleSeal}
                >
                  {sealing ? 'Sealing SHA-256 Packet...' : 'Seal SHA-256 Attestation Packet'}
                </Button>
                <Button onClick={loadCompliance}>Re-Verify Controls</Button>
              </ButtonGroup>

              {report.existingSeal && (
                <Stack space="space.100">
                  <Heading size="small">Canonical External Examiner Packet (JSON + SHA-256)</Heading>
                  <CodeBlock
                    language="json"
                    text={JSON.stringify(report.existingSeal, null, 2)}
                  />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.100">
              <Heading size="small">Invoke ReguTrace Compliance Auditor in Rovo Chat</Heading>
              <Text>
                ReguTrace ships a dedicated Atlassian Rovo Agent equipped with 4 forensic change-control actions so compliance officers and release leads can audit entire release trains conversationally:
              </Text>
              <CodeBlock language="bash" text={rovoAgentPrompt} />
            </Stack>
          </Box>
        </TabPanel>
        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <ButtonGroup>
                <Button appearance="primary" isDisabled={queueBusy} onClick={seedQueue}>Seed Regulated FinTech Scenario</Button>
                <Button isDisabled={queueBusy} onClick={loadQueue}>Scan Audit Queue</Button>
              </ButtonGroup>
              {queueMsg && <Text>{queueMsg}</Text>}
              {queue && (
                <>
                  <Text>{`Audited ${queue.totalAudited} | Non-compliant: ${queue.counts.nonCompliantBlock} | SoD violations: ${queue.counts.sodViolations} | Audit ready: ${queue.counts.auditReady} | Ledger: ${queue.chainVerification.valid ? 'VERIFIED' : 'TAMPER ALERT'}`}</Text>
                  <DynamicTable
                    head={{ cells: [{ key: 'i', content: 'Ticket' }, { key: 's', content: 'Score' }, { key: 'v', content: 'Verdict' }, { key: 'd', content: 'SoD' }] }}
                    rows={queue.reports.map((r) => ({ key: r.issueKey, cells: [
                      {
                        key: 'i',
                        content: (
                          <Button
                            appearance="default"
                            spacing="compact"
                            iconAfter="shortcut"
                            onClick={() =>
                              router.open({
                                target: NavigationTarget.Issue,
                                issueKey: r.issueKey,
                              })
                            }
                          >
                            {r.issueKey}
                          </Button>
                        ),
                      },
                      { key: 's', content: <Text>{`${r.complianceScore}/100`}</Text> },
                      { key: 'v', content: <Lozenge appearance={verdictLozenge(r.auditVerdict)}>{r.auditVerdict}</Lozenge> },
                      { key: 'd', content: <Text>{r.sod.sodStatus}</Text> },
                    ] }))}
                  />
                </>
              )}
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <ReguTraceIssuePanel />
  </React.StrictMode>
);
