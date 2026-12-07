import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

function run(args, input) {
  return spawnSync(process.execPath, ['--no-warnings', ...args], { encoding: 'utf8', input });
}

function json(value) {
  return JSON.stringify(value);
}

test('双路交付经命令行由实验室、医院、授权员三角色实际办成', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'custody-cli-'));
  const labDb = join(dir, 'lab.sqlite');
  const hospDb = join(dir, 'hospital.sqlite');
  const labId = join(dir, 'lab.json');
  const hospId = join(dir, 'hospital.json');
  const officerId = join(dir, 'officer.json');
  const work = (name) => join(dir, name);
  const lab = ['bin/desk.js', '--db', labDb, '--identity', labId];
  const hosp = ['bin/desk.js', '--db', hospDb, '--identity', hospId];
  try {
    // 身份与授权员签名身份。
    const labCard = JSON.parse(run(['bin/desk.js', 'identity-new', 'lab', labId]).stdout);
    const hospCard = JSON.parse(run(['bin/desk.js', 'identity-new', 'hospital', hospId]).stdout);
    const officerCard = JSON.parse(run(['bin/officer.js', 'identity-new', 'officer', officerId]).stdout);
    assert.equal(officerCard.boxPublic, undefined);
    assert.equal(statSync(officerId).mode & 0o777, 0o600);

    // 互相登记对端与授权员。
    assert.equal(run([...lab, 'peer-add', '-'], json(hospCard)).status, 0);
    assert.equal(run([...hosp, 'peer-add', '-'], json(labCard)).status, 0);
    assert.equal(run([...lab, 'officer-add', '-'], json(officerCard)).status, 0);
    assert.equal(run([...hosp, 'officer-add', '-'], json(officerCard)).status, 0);

    const now = Date.now();
    const grant = {
      id: 'perm', direction: 'out', peer: 'hospital', referral: 'ref', subject: 'subj',
      purpose: 'consultation', starts: now - 1000, ends: now + 100_000, allowance: 5,
    };
    assert.equal(run([...lab, 'grant-add', '-'], json(grant)).status, 0);
    assert.equal(run([...hosp, 'grant-add', '-'], json({ ...grant, direction: 'in', peer: 'lab' })).status, 0);

    // 签发合成报告。
    assert.equal(run([...lab, 'issue', '-'], json({
      report: 'r1', referral: 'ref', subject: 'subj', expectedVersion: 0,
      content: { kind: 'synthetic-lab-summary', summary: '命令行机密正文' },
    })).status, 0);

    // 路径一：保管密封。
    const prepared = JSON.parse(run([...lab, 'custody-prepare', '-'], json({
      grantId: 'perm', report: 'r1', version: 1, ttlMs: 50_000,
    })).stdout);
    const offered = JSON.parse(run([...lab, 'custody-offer', '-'], json({
      custodyId: prepared.custodyId,
    })).stdout);
    writeFileSync(work('packet.json'), json(offered.packet));
    const held = JSON.parse(run([...hosp, 'custody-receive', work('packet.json')]).stdout);
    assert.equal(held.state, 'HELD');
    writeFileSync(work('held-receipt.json'), json(held.receipt));
    assert.equal(run([...lab, 'custody-ack', work('held-receipt.json')]).status, 0);

    // 医院此刻还看不到正文。
    assert.equal(run([...hosp, 'report', '-'], json({ peer: 'lab', report: 'r1' })).status, 1);

    // 路径二：授权申请、授权员确认、授权令签发。
    assert.equal(run([...lab, 'authorization-request', '-'], json({
      authorizationId: 'auth1', officer: 'officer', custodyId: prepared.custodyId,
      validUntil: now + 80_000,
    })).status, 0);
    const reviewPacket = JSON.parse(run([...lab, 'authorization-review-packet', '-'], json({
      authorizationId: 'auth1',
    })).stdout);
    writeFileSync(work('review.json'), json(reviewPacket));
    const review = JSON.parse(run(['bin/officer.js', '--db', join(dir, 'officer.sqlite'),
      '--identity', officerId, 'review', work('review.json')]).stdout);
    assert.equal(JSON.stringify(review).includes('命令行机密正文'), false);
    const warrant = JSON.parse(run([...lab, 'warrant-issue', '-'], json({
      authorizationId: 'auth1', decision: review.decision, signature: review.signature, ttlMs: 40_000,
    })).stdout);
    writeFileSync(work('warrant.json'), json(warrant.packet));
    const adopted = JSON.parse(run([...hosp, 'warrant-receive', work('warrant.json')]).stdout);
    assert.equal(adopted.state, 'ADOPTED');
    writeFileSync(work('adopt-receipt.json'), json(adopted.receipt));
    assert.equal(run([...lab, 'custody-ack', work('adopt-receipt.json')]).status, 0);

    // 正式收取与三事实。
    const report = JSON.parse(run([...hosp, 'report', '-'], json({ peer: 'lab', report: 'r1' })).stdout);
    assert.equal(report.content.summary, '命令行机密正文');
    const facts = JSON.parse(run([...lab, 'delivery-facts', '-'], json({
      peer: 'hospital', report: 'r1',
    })).stdout);
    assert.deepEqual(
      { c: facts[0].custodyProvided, r: facts[0].releaseProvided, a: facts[0].formallyAdopted },
      { c: true, r: true, a: true });

    // 三端对账通过。
    assert.equal(JSON.parse(run([...lab, 'verify']).stdout).custodySend.adopted, 1);
    assert.equal(JSON.parse(run([...hosp, 'verify']).stdout).custodyReceive.adopted, 1);
    assert.equal(run(['bin/officer.js', '--db', join(dir, 'officer.sqlite'),
      '--identity', officerId, 'verify']).status, 0);

    // 私有文件权限放宽后被拒。
    chmodSync(officerId, 0o644);
    assert.equal(run(['bin/officer.js', '--db', join(dir, 'officer.sqlite'),
      '--identity', officerId, 'decisions']).status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
