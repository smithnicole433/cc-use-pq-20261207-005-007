import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ExchangeDesk } from '../desk/clinic.js';
import { OfficerDesk } from '../desk/officer.js';
import { newIdentity } from '../exchange/wire.js';
import { newSignerIdentity, openCustody } from '../exchange/custody.js';

function setup(path) {
  const identities = {
    lab: newIdentity('demo-lab'),
    hospital: newIdentity('demo-hospital'),
  };
  let now = 1_800_000_000_000;
  const open = (name) => new ExchangeDesk(join(path, name + '.sqlite'), identities[name], { clock: () => now });
  return { open, advance: () => { now += 1000; }, get now() { return now; } };
}

function signReport(desk, expectedVersion, summary) {
  return desk.issue({
    report: 'demo-report',
    referral: 'demo-referral',
    subject: 'person-token',
    expectedVersion,
    content: { kind: 'synthetic-lab-summary', summary },
  });
}

function exchange(directory) {
  const environment = setup(directory);
  const lab = environment.open('lab');
  let hospital = environment.open('hospital');
  try {
    lab.connect(hospital.card());
    hospital.connect(lab.card());
    const access = {
      id: 'test-consult',
      referral: 'demo-referral',
      subject: 'person-token',
      purpose: 'consultation',
      starts: environment.now - 1000,
      ends: environment.now + 60_000,
      allowance: 2,
    };
    lab.grant({ ...access, peer: hospital.card().institution, direction: 'out' });
    hospital.grant({ ...access, peer: lab.card().institution, direction: 'in' });
    const issued = signReport(lab, 0, '示例原始结论');
    signReport(lab, 1, '示例补充说明');

    const first = lab.prepare({ grantId: access.id, report: issued.report, version: 1, ttlMs: 30_000 });
    const second = lab.prepare({ grantId: access.id, report: issued.report, version: 2, ttlMs: 30_000 });
    const late = lab.offer({ message: second.message });
    assert.equal(JSON.stringify(late.packet).includes('示例补充说明'), false);
    const pending = hospital.receive(late.packet);
    assert.equal(pending.reason, 'PREDECESSOR_MISSING');
    assert.equal(lab.acknowledge(pending.receipt).state, 'DEFERRED');
    hospital.close();
    hospital = null;
    hospital = environment.open('hospital');
    environment.advance();

    const earlier = hospital.receive(lab.offer({ message: first.message }).packet);
    assert.equal(earlier.outcome, 'APPLIED');
    assert.equal(lab.acknowledge(earlier.receipt).state, 'DELIVERED');
    const current = hospital.retry({ peer: lab.card().institution, message: second.message });
    assert.equal(current.outcome, 'APPLIED');
    assert.equal(lab.acknowledge(current.receipt).state, 'DELIVERED');
    assert.deepEqual(hospital.receive(late.packet).receipt, current.receipt);
    const report = hospital.report({ peer: lab.card().institution, report: issued.report });
    assert.equal(report.version, 2);

    const stopped = lab.withdraw({ id: access.id, direction: 'out', reason: '示例办理完成' });
    assert.equal(stopped.stopped, 0);
    return {
      firstReceivingDecision: pending.reason,
      repairedReportVersion: report.version,
      deliveredVersions: lab.outgoing({ state: 'DELIVERED' }).map((entry) => entry.version).sort(),
      receiverAudit: hospital.verify(),
      senderAudit: lab.verify(),
    };
  } finally {
    lab.close();
    hospital?.close();
  }
}

function dualPath(path) {
  const identities = {
    lab: newIdentity('dual-lab'),
    hospital: newIdentity('dual-hospital'),
  };
  const officerIdentity = newSignerIdentity('dual-officer');
  let now = 1_800_000_000_000;
  const open = (file, role) => new ExchangeDesk(join(path, file + '.sqlite'), identities[role], { clock: () => now });
  const lab = open('dual-lab', 'lab');
  const hospital = open('dual-hospital', 'hospital');
  const officer = new OfficerDesk(join(path, 'dual-officer.sqlite'), officerIdentity, { clock: () => now });
  try {
    lab.connect(hospital.card());
    hospital.connect(lab.card());
    lab.officerAdd(officer.card());
    hospital.officerAdd(officer.card());
    const access = {
      id: 'dual-consult', referral: 'dual-referral', subject: 'dual-person',
      purpose: 'consultation', starts: now - 1000, ends: now + 90_000, allowance: 3,
    };
    lab.grant({ ...access, peer: 'dual-hospital', direction: 'out' });
    hospital.grant({ ...access, peer: 'dual-lab', direction: 'in' });
    lab.issue({
      report: 'dual-report', referral: 'dual-referral', subject: 'dual-person', expectedVersion: 0,
      content: { kind: 'synthetic-lab-summary', summary: '提前保管的机密结论' },
    });

    // 路径一：报告密文先到，医院只登记保管。
    const prepared = lab.custodyPrepare({
      grantId: access.id, report: 'dual-report', version: 1, ttlMs: 60_000,
    });
    const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
    const held = hospital.custodyReceive(offered.packet);
    assert.equal(held.state, 'HELD');
    lab.custodyAcknowledge(held.receipt);
    const outer = openCustody(offered.packet, identities.hospital, lab.card());
    assert.equal(JSON.stringify(outer.inner).includes('提前保管的机密结论'), false);
    assert.throws(() => hospital.report({ peer: 'dual-lab', report: 'dual-report' }),
      { code: 'UNKNOWN_REPORT' });

    // 路径二：独立授权员确认，实验室签发授权令，医院解封并正式收取。
    lab.authorizationRequest({
      authorizationId: 'dual-auth', officer: 'dual-officer',
      custodyId: prepared.custodyId, validUntil: now + 70_000,
    });
    const review = officer.review(lab.authorizationReviewPacket({ authorizationId: 'dual-auth' }));
    assert.equal(JSON.stringify(review).includes('提前保管的机密结论'), false);
    const warrant = lab.warrantIssue({
      authorizationId: 'dual-auth', decision: review.decision, signature: review.signature, ttlMs: 40_000,
    });
    const adopted = hospital.warrantReceive(warrant.packet);
    assert.equal(adopted.state, 'ADOPTED');
    lab.custodyAcknowledge(adopted.receipt);
    const report = hospital.report({ peer: 'dual-lab', report: 'dual-report' });
    assert.equal(report.content.summary, '提前保管的机密结论');

    // 事后撤销不收回已正式采用的材料。
    const revocation = officer.revoke({ authorizationId: 'dual-auth', reason: '演示事后撤销' });
    lab.revocationNotice({
      authorizationId: 'dual-auth', notice: revocation.notice, signature: revocation.signature,
    });
    const standing = hospital.revocationReceive({
      peer: 'dual-lab', officer: 'dual-officer', notice: revocation.notice, signature: revocation.signature,
    });
    assert.equal(standing.outcome, 'REVOKE_STANDING');
    lab.custodyAcknowledge(standing.receipt);

    return {
      保管回执: held.receipt.body.outcome,
      外层无正文: JSON.stringify(outer.inner).includes('提前保管的机密结论') === false,
      授权员无正文: JSON.stringify(review).includes('提前保管的机密结论') === false,
      正式采用版本: report.version,
      事后撤销结果: standing.outcome,
      实验室三事实: lab.deliveryFacts({ peer: 'dual-hospital', report: 'dual-report' })[0],
      实验室对账: lab.verify(),
      医院对账: hospital.verify(),
      授权员对账: officer.verify(),
    };
  } finally {
    lab.close();
    hospital.close();
    officer.close();
  }
}

const directory = mkdtempSync(join(tmpdir(), 'clinical-exchange-demo-'));
try {
  console.log(JSON.stringify({ 普通密封交换: exchange(directory) }, null, 2));
  console.log(JSON.stringify({ 双路安全交付: dualPath(directory) }, null, 2));
} finally {
  rmSync(directory, { force: true, recursive: true });
}
