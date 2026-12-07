import { randomUUID } from 'node:crypto';
import { ensure, hash, id, int, shape, text } from './wire.js';
import {
  checkCustodyReceipt, newReleaseKey, sealCustody, sealReportLayers,
  sealWarrant, signerCard, validateSignerCard, verifyDecision, verifyRevocation,
} from './custody.js';
import { event, json, parse } from '../desk/database.js';

export const maximumCustodyTtl = 7 * 24 * 60 * 60 * 1000;
const activeOut = ['READY', 'OFFERED', 'HELD', 'DEFERRED'];

function outMetadata(row) {
  return {
    custodyId: row.custody_id,
    peer: row.peer,
    grantId: row.grant_id,
    report: row.report,
    version: row.version,
    state: row.state,
    packetHash: row.packet_hash,
    reportDigest: row.report_digest,
    expires: row.expires,
    offerCount: row.offer_count,
    offeredAt: row.offered_at,
    heldAt: row.held_at,
    adoptedAt: row.adopted_at,
    stopReason: row.stop_reason,
  };
}

function authMetadata(row) {
  return {
    authorizationId: row.authorization_id,
    officer: row.officer,
    peer: row.peer,
    custodyId: row.custody_id,
    reportDigest: row.report_digest,
    grantId: row.grant_id,
    state: row.state,
    expires: row.expires,
    decisionSignedAt: row.decision_signed_at,
    warrantPacketHash: row.warrant_packet_hash,
    cancelReason: row.cancel_reason,
    revokeReason: row.revoke_reason,
  };
}

export class CustodyDispatch {
  constructor(db, identity, authority, reports) {
    this.db = db;
    this.identity = identity;
    this.authority = authority;
    this.reports = reports;
  }

  /* ------------------------------- 授权员登记 ------------------------------- */

  addOfficer(card, now) {
    validateSignerCard(card);
    ensure(card.institution !== this.identity.institution, 'ROUTE', '不能将本机构登记为授权员');
    const existing = this.db.one('SELECT * FROM officers WHERE institution=?', card.institution);
    if (existing) {
      ensure(existing.card === json(card), 'OFFICER_CONFLICT', '该授权员的公钥已登记');
      return event(card.institution, this.describeOfficer(existing));
    }
    const reused = this.db.all('SELECT card FROM officers')
      .some(({ card: saved }) => parse(saved).signPublic === card.signPublic);
    ensure(!reused, 'OFFICER_CONFLICT', '另一授权员已使用该公钥');
    this.db.run('INSERT INTO officers(institution,card,registered) VALUES (?,?,?)',
      card.institution, json(card), now);
    return event(card.institution, this.describeOfficer(this.db.one(
      'SELECT * FROM officers WHERE institution=?', card.institution)));
  }

  describeOfficer(row) {
    return { institution: row.institution, fingerprint: hash(parse(row.card)), registered: row.registered };
  }

  officerCard(institution) {
    const row = this.db.one('SELECT * FROM officers WHERE institution=?', id(institution));
    ensure(row, 'UNKNOWN_OFFICER', '授权员未登记');
    return parse(row.card);
  }

  listOfficers() {
    return this.db.all('SELECT * FROM officers ORDER BY institution').map((row) => this.describeOfficer(row));
  }

  /* ------------------------------- 保管路：双层密封 ------------------------------- */

  prepareCustody(input, now) {
    shape(input, ['grantId', 'report', 'version', 'ttlMs']);
    int(input.ttlMs, 1, maximumCustodyTtl);
    const grant = this.authority.requireGrant(input.grantId, 'out');
    const report = this.reports.source(input.report, input.version);
    const before = this.db.one('SELECT * FROM custody_out WHERE grant_id=? AND report=? AND version=?',
      grant.id, report.report, report.version);
    if (before) {
      return event(before.custody_id, outMetadata(before));
    }
    const violation = this.authority.activeGrant(grant, {
      peer: grant.peer,
      referral: report.referral,
      subject: report.subject,
      purpose: grant.purpose,
    }, now, { consume: true });
    ensure(!violation, violation, '报告不符合发送许可');
    const peer = this.authority.peer(grant.peer);
    const custodyId = randomUUID();
    const releaseKey = newReleaseKey();
    const dek = newReleaseKey();
    const layers = sealReportLayers({
      report, custodyId, target: peer.institution, releaseKey, dek,
    });
    const expires = Math.min(now + input.ttlMs, grant.ends);
    const packet = sealCustody({
      custodyId, expires, now, from: this.identity, to: peer,
      inner: {
        grantId: grant.id,
        purpose: grant.purpose,
        custodyId,
        reportDigest: layers.reportDigest,
        sealedReport: layers.sealedReport,
        dekWrap: layers.dekWrap,
        report: {
          report: report.report, version: report.version, referral: report.referral,
          subject: report.subject, issuer: report.issuer, signedAt: report.signedAt,
        },
      },
    });
    this.authority.consume(grant);
    const digest = hash(packet);
    this.db.run(`INSERT INTO custody_out(custody_id,peer,grant_id,report,version,packet,packet_hash,report_digest,
      release_key,dek,created,expires,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'READY')`,
    custodyId, peer.institution, grant.id, report.report, report.version, json(packet), digest,
    layers.reportDigest, releaseKey.toString('base64'), dek.toString('base64'), now, expires);
    return event(custodyId, outMetadata(this.outRow(custodyId)), { digest, grantId: grant.id });
  }

  outRow(custodyId) {
    const row = this.db.one('SELECT * FROM custody_out WHERE custody_id=?', id(custodyId));
    ensure(row, 'UNKNOWN_CUSTODY', '找不到保管送件');
    return row;
  }

  offerCustody(input, now) {
    shape(input, ['custodyId']);
    const row = this.outRow(input.custodyId);
    if (!activeOut.includes(row.state)) {
      return event(row.custody_id, outMetadata(row));
    }
    const stopped = this.unavailable(row, now);
    if (stopped) {
      this.db.run('UPDATE custody_out SET state=?,stop_reason=? WHERE custody_id=?',
        'STOPPED', stopped, row.custody_id);
      return event(row.custody_id, outMetadata(this.outRow(row.custody_id)));
    }
    const packet = parse(row.packet);
    ensure(hash(packet) === row.packet_hash, 'INTEGRITY', '保管密封件摘要不一致');
    const next = row.state === 'DEFERRED' ? row.state : 'OFFERED';
    this.db.run('UPDATE custody_out SET state=?,offer_count=offer_count+1,offered_at=? WHERE custody_id=?',
      next, now, row.custody_id);
    return event(row.custody_id,
      { ...outMetadata(this.outRow(row.custody_id)), packet },
      { digest: row.packet_hash, state: next });
  }

  unavailable(row, now) {
    const peer = this.authority.peerRow(row.peer);
    if (peer.disabled !== null) {
      return 'PEER_DISABLED';
    }
    const grant = this.authority.requireGrant(row.grant_id, 'out');
    if (grant.withdrawn !== null) {
      return 'GRANT_WITHDRAWN';
    }
    if (now >= row.expires) {
      return 'EXPIRED';
    }
    return null;
  }

  stopGrant(grantId, reason) {
    return this.db.run(`UPDATE custody_out SET state='STOPPED',stop_reason=?
      WHERE grant_id=? AND state IN ('READY','OFFERED','HELD','DEFERRED')`, reason, grantId).changes;
  }

  stopPeer(peer, reason) {
    return this.db.run(`UPDATE custody_out SET state='STOPPED',stop_reason=?
      WHERE peer=? AND state IN ('READY','OFFERED','HELD','DEFERRED')`, reason, peer).changes;
  }

  expire(peer, now, limit) {
    const rows = this.db.all(`SELECT custody_id FROM custody_out WHERE state IN ('READY','OFFERED','HELD','DEFERRED')
      AND expires<=? AND (? IS NULL OR peer=?) ORDER BY expires,custody_id LIMIT ?`, now, peer, peer, limit);
    for (const { custody_id: custodyId } of rows) {
      this.db.run("UPDATE custody_out SET state='STOPPED',stop_reason='EXPIRED' WHERE custody_id=?", custodyId);
    }
    return rows.map(({ custody_id: custodyId }) => custodyId);
  }

  /* ------------------------------- 授权路：申请与授权令 ------------------------------- */

  requestAuthorization(input, now) {
    shape(input, ['authorizationId', 'officer', 'custodyId', 'validUntil']);
    const authorizationId = id(input.authorizationId);
    const custody = this.outRow(input.custodyId);
    this.officerCard(input.officer);
    int(input.validUntil);
    ensure(input.validUntil > now, 'FORMAT', '授权有效期必须晚于当前时刻');
    const existing = this.authRow(authorizationId);
    ensure(!existing, 'AUTHORIZATION_EXISTS', '授权标识已存在');
    const grant = this.authority.requireGrant(custody.grant_id, 'out');
    this.db.run(`INSERT INTO authorizations(authorization_id,officer,peer,custody_id,report_digest,grant_id,
      referral,subject,purpose,created,expires,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    authorizationId, input.officer, custody.peer, custody.custody_id, custody.report_digest, custody.grant_id,
    grant.referral, grant.subject, grant.purpose, now, input.validUntil, 'REQUESTED');
    return event(authorizationId, authMetadata(this.authRow(authorizationId)));
  }

  authRow(authorizationId) {
    return this.db.one('SELECT * FROM authorizations WHERE authorization_id=?', id(authorizationId));
  }

  reviewPacket(authorizationId) {
    const row = this.authRow(authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权申请不存在');
    return {
      authorizationId: row.authorization_id,
      target: row.peer,
      custodyId: row.custody_id,
      reportDigest: row.report_digest,
      grantId: row.grant_id,
      referral: row.referral,
      subject: row.subject,
      purpose: row.purpose,
      validUntil: row.expires,
    };
  }

  cancelAuthorization(input, now) {
    shape(input, ['authorizationId', 'reason']);
    text(input.reason, 300);
    const row = this.authRow(input.authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权申请不存在');
    ensure(['REQUESTED', 'CONFIRMED'].includes(row.state), 'AUTHORIZATION_STATE',
      '授权令已发出或已终局，不能由申请侧取消');
    this.db.run('UPDATE authorizations SET state=?,cancel_reason=? WHERE authorization_id=?',
      'CANCELLED', input.reason, input.authorizationId);
    return event(input.authorizationId, authMetadata(this.authRow(input.authorizationId)));
  }

  issueWarrant(input, now) {
    shape(input, ['authorizationId', 'decision', 'signature', 'ttlMs']);
    int(input.ttlMs, 1, maximumCustodyTtl);
    const row = this.authRow(input.authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权申请不存在');
    ensure(row.state !== 'CANCELLED', 'AUTHORIZATION_STATE', '授权已取消，不能签发授权令');
    ensure(row.state !== 'REVOKED', 'AUTHORIZATION_STATE', '授权已撤销，不能签发授权令');
    ensure(row.state !== 'WARRANTED' && row.state !== 'ADOPTED', 'AUTHORIZATION_STATE', '授权令已签发');
    const officer = this.officerCard(row.officer);
    const decision = verifyDecision(input.decision, input.signature, officer);
    ensure(decision.authorizationId === row.authorization_id && decision.target === row.peer
      && decision.reportDigest === row.report_digest && decision.grantId === row.grant_id
      && decision.custodyId === row.custody_id, 'AUTHORIZATION_SCOPE', '决定书与申请绑定不一致');
    ensure(decision.validUntil > now, 'AUTHORIZATION_WINDOW', '授权决定已过有效期');
    const custody = this.outRow(row.custody_id);
    ensure(now < custody.expires, 'AUTHORIZATION_WINDOW', '保管密封件已过期，不能再签发授权令');
    const peer = this.authority.peer(row.peer);
    const releaseKey = Buffer.from(custody.release_key, 'base64');
    const expires = Math.min(now + input.ttlMs, decision.validUntil, custody.expires);
    ensure(expires > now, 'AUTHORIZATION_WINDOW', '授权令有效期无效');
    const packet = sealWarrant({
      authorizationId: row.authorization_id, expires, now, from: this.identity, to: peer,
      inner: {
        authorizationId: row.authorization_id,
        custodyId: row.custody_id,
        reportDigest: row.report_digest,
        grantId: row.grant_id,
        target: row.peer,
        decision,
        signature: input.signature,
        officer: signerCard(officer),
        release: releaseKey.toString('base64'),
      },
    });
    const packetHash = hash(packet);
    this.db.run(`UPDATE authorizations SET state='WARRANTED',decision=?,decision_signed_at=?,warrant=?,
      warrant_packet_hash=? WHERE authorization_id=?`,
    json(decision), decision.issuedAt, json(packet), packetHash, row.authorization_id);
    return event(row.authorization_id,
      { ...authMetadata(this.authRow(row.authorization_id)), packet },
      { packetHash });
  }

  revocationNotice(input, now) {
    shape(input, ['authorizationId', 'notice', 'signature']);
    const row = this.authRow(input.authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权申请不存在');
    const officer = this.officerCard(row.officer);
    const notice = verifyRevocation(input.notice, input.signature, officer);
    ensure(notice.authorizationId === row.authorization_id, 'AUTHORIZATION_SCOPE', '撤销通知与授权标识不符');
    ensure(row.state !== 'CANCELLED', 'AUTHORIZATION_STATE', '已取消的申请不会进入撤销流程');
    if (row.state === 'REVOKED' || row.state === 'ADOPTED') {
      return event(row.authorization_id, { state: row.state, notice, replay: true });
    }
    this.db.run("UPDATE authorizations SET state='REVOKED',revoke_reason=? WHERE authorization_id=?",
      notice.reason, row.authorization_id);
    return event(row.authorization_id, { state: 'REVOKED', notice, signature: input.signature });
  }

  /* ------------------------------- 医院回执核对：三种事实 ------------------------------- */

  acceptCustodyReceipt(receipt, now) {
    shape(receipt, ['protocol', 'body', 'signature']);
    const body = receipt.body;
    const refId = body.kind === 'CUSTODY'
      ? this.db.one('SELECT * FROM custody_out WHERE custody_id=?', body.refId)
      : this.db.one('SELECT * FROM authorizations WHERE authorization_id=?', body.refId);
    ensure(refId, 'UNKNOWN_REFERENCE', '回执找不到对应业务对象');
    const peer = this.authority.peer(body.from, false);
    const checked = checkCustodyReceipt(receipt, peer, this.identity.institution);
    ensure(checked.time <= now + 300_000, 'RECEIPT_TIME', '回执时间超出可接受时差');
    return checked.kind === 'CUSTODY'
      ? this.acceptHeldReceipt(checked, receipt, now)
      : this.acceptReleaseReceipt(checked, receipt, now);
  }

  acceptHeldReceipt(body, receipt, now) {
    const row = this.outRow(body.refId);
    ensure(body.packetHash === row.packet_hash && row.offer_count > 0, 'RECEIPT_MISMATCH',
      '回执未对应已实际取出的同一保管密封件');
    if (row.held_receipt !== null && row.state !== 'DEFERRED') {
      return event(row.custody_id, outMetadata(row), { replay: true });
    }
    if (body.outcome === 'HELD') {
      this.db.run('UPDATE custody_out SET state=?,held_receipt=?,held_at=? WHERE custody_id=?',
        'HELD', json(receipt), now, row.custody_id);
    } else if (body.outcome === 'DEFERRED') {
      if (row.state !== 'STOPPED') {
        this.db.run("UPDATE custody_out SET state='DEFERRED',held_receipt=? WHERE custody_id=?",
          json(receipt), row.custody_id);
      } else {
        this.db.run('UPDATE custody_out SET held_receipt=? WHERE custody_id=?', json(receipt), row.custody_id);
      }
    } else {
      this.db.run("UPDATE custody_out SET state='REJECTED',stop_reason=? WHERE custody_id=?",
        body.reason, row.custody_id);
    }
    return event(row.custody_id, outMetadata(this.outRow(row.custody_id)), { outcome: body.outcome });
  }

  acceptReleaseReceipt(body, receipt, now) {
    const auth = this.authRow(body.refId);
    if (body.kind === 'WARRANT') {
      ensure(body.packetHash === auth.warrant_packet_hash, 'RECEIPT_MISMATCH', '回执未对应同一授权令');
      if (body.outcome === 'ADOPTED') {
        this.db.run("UPDATE authorizations SET state='ADOPTED' WHERE authorization_id=? AND state!='ADOPTED'",
          auth.authorization_id);
        this.db.run("UPDATE custody_out SET state='ADOPTED',adopt_receipt=?,adopted_at=? WHERE custody_id=?",
          json(receipt), now, auth.custody_id);
      }
      return event(auth.authorization_id, authMetadata(this.authRow(auth.authorization_id)),
        { outcome: body.outcome });
    }
    // REVOCATION 回执：只能记录撤销事实，绝不把已正式采用的材料改回去。
    if (auth.state === 'ADOPTED') {
      ensure(body.outcome === 'REVOKE_STANDING', 'RECEIPT_CONFLICT',
        '已正式采用的原件不能被记成收回');
      // 明确保持 ADOPTED 终局，撤销不产生任何状态回退。
      return event(auth.authorization_id, authMetadata(auth), { outcome: body.outcome, standing: true });
    }
    if (body.outcome === 'REVOKED') {
      this.db.run("UPDATE authorizations SET state='REVOKED' WHERE authorization_id=?", auth.authorization_id);
    }
    return event(auth.authorization_id, authMetadata(this.authRow(auth.authorization_id)),
      { outcome: body.outcome });
  }

  /* ------------------------------- 查询 ------------------------------- */

  listCustody(query = {}) {
    shape(query, [], ['peer', 'state', 'limit']);
    const peer = query.peer === undefined ? null : id(query.peer);
    const state = query.state ?? null;
    const states = [...activeOut, 'ADOPTED', 'REJECTED', 'STOPPED'];
    ensure(state === null || states.includes(state), 'FORMAT', '未知保管送件状态');
    const limit = int(query.limit ?? 100, 1, 500);
    return this.db.all(`SELECT * FROM custody_out WHERE (? IS NULL OR peer=?) AND (? IS NULL OR state=?)
      ORDER BY created,custody_id LIMIT ?`, peer, peer, state, state, limit).map(outMetadata);
  }

  custodyDetail(query) {
    shape(query, ['custodyId']);
    const row = this.outRow(query.custodyId);
    return {
      ...outMetadata(row),
      heldReceipt: row.held_receipt ? parse(row.held_receipt) : null,
      adoptReceipt: row.adopt_receipt ? parse(row.adopt_receipt) : null,
    };
  }

  listAuthorizations(query = {}) {
    shape(query, [], ['peer', 'state', 'limit']);
    const peer = query.peer === undefined ? null : id(query.peer);
    const state = query.state ?? null;
    ensure(state === null || ['REQUESTED', 'CONFIRMED', 'CANCELLED', 'REVOKED', 'WARRANTED', 'ADOPTED']
      .includes(state), 'FORMAT', '未知授权状态');
    const limit = int(query.limit ?? 100, 1, 500);
    return this.db.all(`SELECT * FROM authorizations WHERE (? IS NULL OR peer=?) AND (? IS NULL OR state=?)
      ORDER BY created,authorization_id LIMIT ?`, peer, peer, state, state, limit).map(authMetadata);
  }

  authorizationDetail(query) {
    shape(query, ['authorizationId']);
    return authMetadata(this.authRow(query.authorizationId));
  }

  deliveryFacts(query) {
    shape(query, ['peer', 'report'], ['version']);
    const peer = id(query.peer);
    const rows = this.db.all('SELECT * FROM custody_out WHERE peer=? AND report=? ORDER BY version',
      peer, id(query.report));
    return rows
      .filter((row) => query.version === undefined || row.version === int(query.version, 1))
      .map((row) => ({
        custodyId: row.custody_id,
        report: row.report,
        version: row.version,
        reportDigest: row.report_digest,
        custodyProvided: row.held_at !== null,
        releaseProvided: this.db.one(
          "SELECT 1 FROM authorizations WHERE custody_id=? AND state IN ('WARRANTED','ADOPTED')",
          row.custody_id) !== undefined,
        formallyAdopted: row.adopted_at !== null,
        heldAt: row.held_at,
        adoptedAt: row.adopted_at,
        state: row.state,
      }));
  }
}
