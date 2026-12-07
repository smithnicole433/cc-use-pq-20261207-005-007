import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { openCustody, openReportLayers, openWarrant } from '../exchange/custody.js';
import {
  NOW, buildWarrant, connectAll, custodyEnv, custodyGrant, issueReport, placeCustody,
} from './custody-fixture.js';

function setup(env, { allowance = 8 } = {}) {
  connectAll(env);
  custodyGrant(env, 'hospital', 'perm', allowance);
  custodyGrant(env, 'other-hospital', 'perm-b', allowance);
  issueReport(env, 'report-a', 0, '机密报告甲正文');
}

test('保管密文先到只能登记保管，医院机构私钥与先到密封件无法得到正文', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital, identities } = env;
  const { prepared, held } = placeCustody(env);
  assert.equal(held.state, 'HELD');
  assert.equal(held.receipt.body.outcome, 'HELD');
  lab.custodyAcknowledge(held.receipt);

  // 医院用机构私钥只能打开外层，内层仍是双层密文，不含正文。
  const outer = openCustody(env.lab.custodyOffer({ custodyId: prepared.custodyId }).packet,
    identities.hospital, lab.card());
  assert.equal(JSON.stringify(outer.inner).includes('机密报告甲正文'), false);
  assert.ok(outer.inner.sealedReport);
  assert.ok(outer.inner.dekWrap);
  assert.equal(outer.inner.release, undefined);

  // 正式收取尚不存在。
  assert.throws(() => hospital.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });
  const facts = lab.deliveryFacts({ peer: 'hospital', report: 'report-a' });
  assert.deepEqual(
    { custody: facts[0].custodyProvided, release: facts[0].releaseProvided, adopted: facts[0].formallyAdopted },
    { custody: true, release: false, adopted: false });
  assert.equal(lab.verify().custodySend.held, 1);
});

test('授权先行时医院可查询原件尚未到达，密文后到自动解封并正式收取', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  const prepared = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 50_000 });

  // 授权路先办。
  const warrant = buildWarrant(env, { authorizationId: 'auth-1', custodyId: prepared.custodyId });
  const warrantFirst = hospital.warrantReceive(warrant.packet);
  assert.equal(warrantFirst.state, 'WARRANT_HELD');
  assert.equal(warrantFirst.receipt.body.reason, 'CUSTODY_NOT_ARRIVED');
  lab.custodyAcknowledge(warrantFirst.receipt);
  // 先办授权的一方能查询原报告密文是否尚未来到。
  assert.equal(hospital.custodyStatus({ peer: 'lab', custodyId: prepared.custodyId }).present, false);

  // 保管密文后到，两路齐备自动解封。
  const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
  const held = hospital.custodyReceive(offered.packet);
  assert.equal(held.state, 'ADOPTED');
  assert.ok(held.adoptionReceipt);
  lab.custodyAcknowledge(held.receipt);
  lab.custodyAcknowledge(held.adoptionReceipt);

  const report = hospital.report({ peer: 'lab', report: 'report-a' });
  assert.equal(report.content.summary, '机密报告甲正文');
  assert.equal(report.sourceMessage, held.custodyId);
  const facts = lab.deliveryFacts({ peer: 'hospital', report: 'report-a' })[0];
  assert.deepEqual(
    { custody: facts.custodyProvided, release: facts.releaseProvided, adopted: facts.formallyAdopted },
    { custody: true, release: true, adopted: true });
  assert.equal(lab.authorizationDetail({ authorizationId: 'auth-1' }).state, 'ADOPTED');
  lab.verify();
  hospital.verify();
});

test('保管先行、授权后到同样解封，实验室无需为等授权重发密文', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  const { prepared, offered, held } = placeCustody(env);
  lab.custodyAcknowledge(held.receipt);
  assert.equal(hospital.custodyStatus({ peer: 'lab', custodyId: prepared.custodyId }).present, true);

  // 重复取出仍是同一密封件，不产生新密文。
  const again = lab.custodyOffer({ custodyId: prepared.custodyId });
  assert.equal(again.offerCount, 2);
  assert.deepEqual(again.packet, offered.packet);

  const warrant = buildWarrant(env, { authorizationId: 'auth-2', custodyId: prepared.custodyId });
  const adopted = hospital.warrantReceive(warrant.packet);
  assert.equal(adopted.state, 'ADOPTED');
  lab.custodyAcknowledge(adopted.receipt);
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);
  assert.equal(lab.custodyOutgoingDetail({ custodyId: prepared.custodyId }).state, 'ADOPTED');
});

test('授权员只能确认授权，其全部材料都无法看到报告正文或解封密钥', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { officer } = env;
  const { prepared } = placeCustody(env);
  buildWarrant(env, { authorizationId: 'auth-x', custodyId: prepared.custodyId });
  const dump = JSON.stringify(officer.list());
  assert.equal(dump.includes('机密报告甲正文'), false);
  assert.equal(dump.includes('sealedReport'), false);
  assert.equal(dump.includes('dekWrap'), false);
  assert.equal(dump.includes('release'), false);
  // 授权员身份只有签名公钥，没有 X25519 密封钥。
  assert.equal(env.officerIdentity.boxPrivate, undefined);
  assert.equal(env.officerIdentity.signPublic.length > 0, true);
  officer.verify();
});

test('另一报告的授权令不能替代解封，摘要不匹配被拒绝', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  issueReport(env, 'report-b', 0, '机密报告乙正文');
  const custodyA = placeCustody(env, { report: 'report-a' });
  const custodyB = placeCustody(env, { report: 'report-b', grantId: 'perm' });
  lab.custodyAcknowledge(custodyA.held.receipt);
  lab.custodyAcknowledge(custodyB.held.receipt);

  // 授权令只指向 report-a。
  const warrantA = buildWarrant(env, { authorizationId: 'auth-a', custodyId: custodyA.prepared.custodyId });
  hospital.warrantReceive(warrantA.packet);
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);

  // report-b 没有指向它的授权令，显式解封失败。
  assert.throws(() => hospital.unseal({ peer: 'lab', custodyId: custodyB.prepared.custodyId }),
    { code: 'WARRANT_MISSING' });
  assert.throws(() => hospital.report({ peer: 'lab', report: 'report-b' }), { code: 'UNKNOWN_REPORT' });
});

test('另一医院无法用目标医院的授权令解封，路由绑定拒绝', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital, otherHospital } = env;
  const prepared = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 50_000 });
  const warrant = buildWarrant(env, { authorizationId: 'auth-h', custodyId: prepared.custodyId });

  // 授权令目标是 hospital，otherHospital 收到应被路由拒绝。
  assert.throws(() => otherHospital.warrantReceive(warrant.packet), { code: 'ROUTE' });

  // otherHospital 自己的保管件无法借助该授权令，仍然只是 HELD。
  const otherPrep = lab.custodyPrepare({ grantId: 'perm-b', report: 'report-a', version: 1, ttlMs: 50_000 });
  const otherOffered = lab.custodyOffer({ custodyId: otherPrep.custodyId });
  const otherHeld = otherHospital.custodyReceive(otherOffered.packet);
  assert.equal(otherHeld.state, 'HELD');
  assert.throws(() => otherHospital.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });

  // 目标医院收到自己的授权令与保管件后正常解封，不受另一医院影响。
  const warrantReceived = hospital.warrantReceive(warrant.packet);
  assert.equal(warrantReceived.state, 'WARRANT_HELD');
  const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
  const held = hospital.custodyReceive(offered.packet);
  assert.equal(held.state, 'ADOPTED');
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);
});

test('已撤销而未发出的授权不能替代，撤销后到达的授权令被拒', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital, officer } = env;
  const { prepared } = placeCustody(env);

  lab.authorizationRequest({
    authorizationId: 'auth-r', officer: 'officer', custodyId: prepared.custodyId, validUntil: NOW + 80_000,
  });
  const review = officer.review(lab.authorizationReviewPacket({ authorizationId: 'auth-r' }));
  const warrant = lab.warrantIssue({
    authorizationId: 'auth-r', decision: review.decision, signature: review.signature, ttlMs: 40_000,
  });
  // 授权员在授权令送达医院前撤销。
  const revocation = officer.revoke({ authorizationId: 'auth-r', reason: '患者撤回授权' });
  lab.revocationNotice({
    authorizationId: 'auth-r', notice: revocation.notice, signature: revocation.signature,
  });
  const hospRevocation = hospital.revocationReceive({
    peer: 'lab', officer: 'officer', notice: revocation.notice, signature: revocation.signature,
  });
  assert.equal(hospRevocation.outcome, 'REVOKED');
  lab.custodyAcknowledge(hospRevocation.receipt);

  // 撤销后授权令才到达，被拒绝且不能解封。
  const late = hospital.warrantReceive(warrant.packet);
  assert.equal(late.receipt.body.outcome, 'REJECTED');
  assert.throws(() => hospital.unseal({ peer: 'lab', custodyId: prepared.custodyId }),
    { code: 'WARRANT_MISSING' });
  assert.throws(() => hospital.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });
  assert.equal(lab.authorizationDetail({ authorizationId: 'auth-r' }).state, 'REVOKED');
});

test('实验室可在授权令发出前取消申请，取消后不能签发授权令', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, officer } = env;
  const { prepared } = placeCustody(env);
  lab.authorizationRequest({
    authorizationId: 'auth-c', officer: 'officer', custodyId: prepared.custodyId, validUntil: NOW + 80_000,
  });
  lab.authorizationCancel({ authorizationId: 'auth-c', reason: '流程终止' });
  assert.equal(lab.authorizationDetail({ authorizationId: 'auth-c' }).state, 'CANCELLED');
  const review = officer.review(lab.authorizationReviewPacket({ authorizationId: 'auth-c' }));
  assert.throws(() => lab.warrantIssue({
    authorizationId: 'auth-c', decision: review.decision, signature: review.signature, ttlMs: 40_000,
  }), { code: 'AUTHORIZATION_STATE' });
});

test('授权失效不得记成已释放材料被收回，已采用报告在撤销后保持', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital, officer } = env;
  const { prepared } = placeCustody(env);
  const warrant = buildWarrant(env, { authorizationId: 'auth-done', custodyId: prepared.custodyId });
  const adopted = hospital.warrantReceive(warrant.packet);
  lab.custodyAcknowledge(adopted.receipt);
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);

  // 正式采用之后授权员撤销。
  const revocation = officer.revoke({ authorizationId: 'auth-done', reason: '事后撤销' });
  lab.revocationNotice({
    authorizationId: 'auth-done', notice: revocation.notice, signature: revocation.signature,
  });
  const standing = hospital.revocationReceive({
    peer: 'lab', officer: 'officer', notice: revocation.notice, signature: revocation.signature,
  });
  assert.equal(standing.outcome, 'REVOKE_STANDING');
  assert.equal(standing.reason, 'ALREADY_ADOPTED');
  lab.custodyAcknowledge(standing.receipt);

  // 报告仍正式保留，授权终局仍是 ADOPTED，不被改回。
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);
  assert.equal(lab.authorizationDetail({ authorizationId: 'auth-done' }).state, 'ADOPTED');
  assert.equal(lab.custodyOutgoingDetail({ custodyId: prepared.custodyId }).state, 'ADOPTED');
});

test('关闭重开后保管与授权状态持久，未集齐两路时重启仍不能解封，集齐后续办', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  const { prepared, held } = placeCustody(env);
  lab.custodyAcknowledge(held.receipt);
  env.closeDesk(hospital);

  const restarted = env.openDesk('hospital');
  // 重启后保管事实仍在，但报告未解封。
  assert.equal(restarted.custodyStatus({ peer: 'lab', custodyId: prepared.custodyId }).state, 'HELD');
  assert.throws(() => restarted.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });
  assert.throws(() => restarted.unseal({ peer: 'lab', custodyId: prepared.custodyId }),
    { code: 'WARRANT_MISSING' });

  // 授权路在重启后到达，续办解封。
  const warrant = buildWarrant(env, { authorizationId: 'auth-p', custodyId: prepared.custodyId });
  const adopted = restarted.warrantReceive(warrant.packet);
  assert.equal(adopted.state, 'ADOPTED');
  assert.equal(restarted.report({ peer: 'lab', report: 'report-a' }).version, 1);
  restarted.verify();
  lab.verify();
});

test('本地接收许可缺失时保管件暂存，补齐许可并取得授权后才能解封', (t) => {
  const env = custodyEnv(t);
  connectAll(env);
  // 只登记发送许可，医院侧暂不登记接收许可。
  env.lab.grant({
    id: 'perm', direction: 'out', peer: 'hospital', referral: 'referral-a', subject: 'case-token',
    purpose: 'consultation', starts: NOW - 1000, ends: NOW + 100_000, allowance: 8,
  });
  issueReport(env, 'report-a', 0, '机密报告甲正文');
  const { lab, hospital } = env;
  const prepared = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 50_000 });
  const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
  const deferred = hospital.custodyReceive(offered.packet);
  assert.equal(deferred.state, 'DEFERRED');
  assert.equal(deferred.receipt.body.reason, 'UNKNOWN_GRANT');

  // 补齐本地接收许可后重审，进入 HELD。
  hospital.grant({
    id: 'perm', direction: 'in', peer: 'lab', referral: 'referral-a', subject: 'case-token',
    purpose: 'consultation', starts: NOW - 1000, ends: NOW + 100_000, allowance: 8,
  });
  const retried = hospital.custodyRetry({ peer: 'lab', custodyId: prepared.custodyId });
  assert.equal(retried.state, 'HELD');

  const warrant = buildWarrant(env, { authorizationId: 'auth-g', custodyId: prepared.custodyId });
  const adopted = hospital.warrantReceive(warrant.packet);
  assert.equal(adopted.state, 'ADOPTED');
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);
  // 正式采用只扣一次接收额度。
  assert.equal(hospital.grants({ peer: 'lab' })[0].used, 1);
});

test('保管件因许可暂缺而 DEFERRED 时授权令先行等待，补齐许可重审即自动解封', (t) => {
  const env = custodyEnv(t);
  connectAll(env);
  const { lab, hospital } = env;
  lab.grant({
    id: 'perm', direction: 'out', peer: 'hospital', referral: 'referral-a', subject: 'case-token',
    purpose: 'consultation', starts: NOW - 1000, ends: NOW + 100_000, allowance: 8,
  });
  issueReport(env, 'report-a', 0, '机密报告甲正文');
  const prepared = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 50_000 });
  const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
  const deferred = hospital.custodyReceive(offered.packet);
  assert.equal(deferred.state, 'DEFERRED');

  // 授权令先到，本地许可同样暂缺，授权令停在 DEFERRED 等待。
  const warrant = buildWarrant(env, { authorizationId: 'auth-defer', custodyId: prepared.custodyId });
  const waiting = hospital.warrantReceive(warrant.packet);
  assert.equal(waiting.state, 'DEFERRED');
  assert.throws(() => hospital.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });

  // 补齐本地接收许可：先重审保管件（仍缺授权令就绪状态），再重审授权令完成解封。
  hospital.grant({
    id: 'perm', direction: 'in', peer: 'lab', referral: 'referral-a', subject: 'case-token',
    purpose: 'consultation', starts: NOW - 1000, ends: NOW + 100_000, allowance: 8,
  });
  const custodyRetry = hospital.custodyRetry({ peer: 'lab', custodyId: prepared.custodyId });
  assert.equal(custodyRetry.state, 'HELD');
  const warrantRetry = hospital.warrantRetry({ peer: 'lab', authorizationId: 'auth-defer' });
  assert.equal(warrantRetry.state, 'ADOPTED');
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).version, 1);
  hospital.verify();
});

test('普通密封件收发仍可办理，与双路交付互不干扰', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  // 普通报告路径（既有能力）。
  const issued = lab.issue({
    report: 'plain', referral: 'referral-a', subject: 'case-token', expectedVersion: 0,
    content: { kind: 'synthetic-lab-summary', summary: '普通报告正文' },
  });
  const prepared = lab.prepare({ grantId: 'perm', report: issued.report, version: 1, ttlMs: 30_000 });
  const offered = lab.offer({ message: prepared.message });
  const received = hospital.receive(offered.packet);
  assert.equal(received.outcome, 'APPLIED');
  lab.acknowledge(received.receipt);
  assert.equal(hospital.report({ peer: 'lab', report: 'plain' }).content.summary, '普通报告正文');

  // 同一许可下双路交付也能办理，两条路径额度各自计数。
  const dual = placeCustody(env, { report: 'report-a' });
  const warrant = buildWarrant(env, { authorizationId: 'auth-mix', custodyId: dual.prepared.custodyId });
  const adopted = hospital.warrantReceive(warrant.packet);
  assert.equal(adopted.state, 'ADOPTED');
  assert.equal(hospital.report({ peer: 'lab', report: 'report-a' }).content.summary, '机密报告甲正文');
  const result = hospital.verify();
  assert.equal(result.receive.applied, 1);
  assert.equal(result.custodyReceive.adopted, 1);
});

test('对账能发现篡改的保管密文与授权状态不一致', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  const { prepared } = placeCustody(env);
  const warrant = buildWarrant(env, { authorizationId: 'auth-v', custodyId: prepared.custodyId });
  const adopted = hospital.warrantReceive(warrant.packet);
  lab.custodyAcknowledge(adopted.receipt);
  assert.equal(hospital.verify().custodyReceive.adopted, 1);

  // 篡改前，实验室侧三事实视图可独立查询。
  const facts = lab.deliveryFacts({ peer: 'hospital', report: 'report-a' })[0];
  assert.equal(facts.formallyAdopted, true);

  const { DatabaseSync: Sqlite } = { DatabaseSync };
  const raw = new Sqlite(env.directory + '/hospital.sqlite');
  try {
    raw.exec("UPDATE custody_in SET report_digest='" + 'a'.repeat(64) + "';");
    assert.throws(() => hospital.verify(), { code: 'INTEGRITY' });
  } finally {
    raw.close();
  }
});

test('保管密封件到期后清扫为终局拒绝，授权令到达也不能解封', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital } = env;
  const prepared = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 100 });
  const offered = lab.custodyOffer({ custodyId: prepared.custodyId });
  const held = hospital.custodyReceive(offered.packet);
  assert.equal(held.state, 'HELD');
  env.advance(200);

  const sweep = hospital.expire({ peer: 'lab' });
  assert.equal(sweep.custodyExpired.receipts[0].receipt.body.outcome, 'REJECTED');
  assert.equal(hospital.custodyStatus({ peer: 'lab', custodyId: prepared.custodyId }).state, 'REJECTED');

  // 过期后不能再就该保管件签发授权令。
  lab.authorizationRequest({
    authorizationId: 'auth-exp', officer: 'officer', custodyId: prepared.custodyId,
    validUntil: env.now() + 80_000,
  });
  const review = env.officer.review(lab.authorizationReviewPacket({ authorizationId: 'auth-exp' }));
  assert.throws(() => lab.warrantIssue({
    authorizationId: 'auth-exp', decision: review.decision, signature: review.signature, ttlMs: 40_000,
  }), { code: 'AUTHORIZATION_WINDOW' });
  assert.throws(() => hospital.report({ peer: 'lab', report: 'report-a' }), { code: 'UNKNOWN_REPORT' });
});

test('解封密钥与目标医院、原件摘要密码学绑定，错拿他院 K 或篡改摘要都解不开', (t) => {
  const env = custodyEnv(t);
  setup(env);
  const { lab, hospital, otherHospital, identities } = env;

  // 目标医院的保管件与授权令。
  const prepA = lab.custodyPrepare({ grantId: 'perm', report: 'report-a', version: 1, ttlMs: 50_000 });
  const packetA = lab.custodyOffer({ custodyId: prepA.custodyId }).packet;
  const warrantA = buildWarrant(env, { authorizationId: 'auth-k1', custodyId: prepA.custodyId });

  // 另一医院的同类保管件与授权令，报告相同但目标不同，K 不同。
  const prepB = lab.custodyPrepare({ grantId: 'perm-b', report: 'report-a', version: 1, ttlMs: 50_000 });
  const warrantB = buildWarrant(env, { authorizationId: 'auth-k2', custodyId: prepB.custodyId });

  const custodyInner = openCustody(packetA, identities.hospital, lab.card()).inner;
  const keyA = Buffer.from(openWarrant(warrantA.packet, identities.hospital, lab.card()).inner.release, 'base64');
  const keyB = Buffer.from(openWarrant(warrantB.packet, identities.otherHospital, lab.card()).inner.release, 'base64');
  assert.notEqual(keyA.toString('base64'), keyB.toString('base64'));

  const layers = {
    reportDigest: custodyInner.reportDigest,
    sealedReport: custodyInner.sealedReport,
    dekWrap: custodyInner.dekWrap,
  };
  // 本医院的 K 能解开。
  const report = openReportLayers({
    layers, custodyId: prepA.custodyId, target: 'hospital', releaseKey: keyA,
  });
  assert.equal(report.content.summary, '机密报告甲正文');
  // 他院的 K 解不开本医院保管件的 DEK 封装。
  assert.throws(() => openReportLayers({
    layers, custodyId: prepA.custodyId, target: 'hospital', releaseKey: keyB,
  }), { code: 'RELEASE_KEY' });
  // 即使拿到本医院 K，目标标识被改也解不开。
  assert.throws(() => openReportLayers({
    layers, custodyId: prepA.custodyId, target: 'other-hospital', releaseKey: keyA,
  }), { code: 'RELEASE_KEY' });
  // 摘要被改，哈希校验失败。
  assert.throws(() => openReportLayers({
    layers: { ...layers, reportDigest: 'a'.repeat(64) },
    custodyId: prepA.custodyId, target: 'hospital', releaseKey: keyA,
  }), { code: 'RELEASE_KEY' });
});
