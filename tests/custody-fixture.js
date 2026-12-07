import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { ExchangeDesk } from '../desk/clinic.js';
import { OfficerDesk } from '../desk/officer.js';
import { newIdentity } from '../exchange/wire.js';
import { newSignerIdentity } from '../exchange/custody.js';
import { NOW } from './fixture.js';

export { NOW };

// 三角色环境：实验室、目标医院、另一医院、独立授权员。
export function custodyEnv(t) {
  const directory = mkdtempSync(join(tmpdir(), 'custody-desk-test-'));
  const identities = {
    lab: newIdentity('lab'),
    hospital: newIdentity('hospital'),
    otherHospital: newIdentity('other-hospital'),
  };
  const deskIdentity = {
    lab: identities.lab,
    hospital: identities.hospital,
    'other-hospital': identities.otherHospital,
  };
  const officerIdentity = newSignerIdentity('officer');
  const opened = new Set();
  let clock = NOW;
  const openDesk = (name) => {
    const institution = name === 'other-hospital' ? name : name;
    const desk = new ExchangeDesk(join(directory, name + '.sqlite'), deskIdentity[institution],
      { clock: () => clock });
    opened.add(desk);
    return desk;
  };
  const closeDesk = (desk) => {
    opened.delete(desk);
    desk.close();
  };
  const lab = openDesk('lab');
  const hospital = openDesk('hospital');
  const otherHospital = openDesk('other-hospital');
  const officer = new OfficerDesk(join(directory, 'officer.sqlite'), officerIdentity, { clock: () => clock });
  opened.add(officer);
  t.after(() => {
    for (const desk of opened) {
      desk.close();
    }
    rmSync(directory, { recursive: true, force: true });
  });
  return {
    directory,
    identities,
    officerIdentity,
    lab,
    hospital,
    otherHospital,
    officer,
    openDesk,
    closeDesk,
    now: () => clock,
    advance: (amount = 1000) => { clock += amount; },
  };
}

export function connectAll(env) {
  env.lab.connect(env.hospital.card());
  env.hospital.connect(env.lab.card());
  env.lab.connect(env.otherHospital.card());
  env.otherHospital.connect(env.lab.card());
  env.lab.officerAdd(env.officer.card());
  env.hospital.officerAdd(env.officer.card());
  env.otherHospital.officerAdd(env.officer.card());
}

export function custodyGrant(env, peer, grantId, allowance = 8) {
  const g = {
    id: grantId, direction: 'out', peer, referral: 'referral-a', subject: 'case-token',
    purpose: 'consultation', starts: NOW - 1000, ends: NOW + 100_000, allowance,
  };
  env.lab.grant(g);
  const hospital = peer === 'hospital' ? env.hospital : env.otherHospital;
  hospital.grant({ ...g, direction: 'in', peer: 'lab' });
}

export function issueReport(env, report, version, summary) {
  return env.lab.issue({
    report, referral: 'referral-a', subject: 'case-token', expectedVersion: version,
    content: { kind: 'synthetic-lab-summary', summary },
  });
}

// 走完保管路：准备、取出、医院登记保管、实验室确认保管事实。
export function placeCustody(env, { grantId = 'perm', report = 'report-a', version = 1, ttlMs = 50_000 } = {}) {
  const prepared = env.lab.custodyPrepare({ grantId, report, version, ttlMs });
  const offered = env.lab.custodyOffer({ custodyId: prepared.custodyId });
  const held = env.hospital.custodyReceive(offered.packet);
  return { prepared, offered, held };
}

// 走完授权路：申请、授权员确认、实验室签发授权令。
export function buildWarrant(env, {
  authorizationId, custodyId, validUntil = NOW + 80_000, ttlMs = 40_000,
}) {
  env.lab.authorizationRequest({
    authorizationId, officer: 'officer', custodyId, validUntil,
  });
  const reviewPacket = env.lab.authorizationReviewPacket({ authorizationId });
  const review = env.officer.review(reviewPacket);
  return env.lab.warrantIssue({
    authorizationId, decision: review.decision, signature: review.signature, ttlMs,
  });
}
