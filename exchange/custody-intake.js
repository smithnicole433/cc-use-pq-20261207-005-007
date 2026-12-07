import { ensure, hash, id, shape } from './wire.js';
import {
  checkCustodyEnvelope, checkWarrantEnvelope, custodyReceipt, digestOf, openCustody, openReportLayers,
  openWarrant, validateSignerCard, verifyDecision, verifyRevocation,
} from './custody.js';
import { event, json, parse } from '../desk/database.js';
import { maximumCustodyTtl } from './custody-dispatch.js';

function heldMetadata(row) {
  return {
    peer: row.peer,
    custodyId: row.custody_id,
    packetHash: row.packet_hash,
    grantId: row.grant_id,
    reportDigest: row.report_digest,
    report: row.report,
    version: row.version,
    state: row.state,
    reason: row.reason,
    expires: row.expires,
    adoptedAt: row.adopted_at,
  };
}

function warrantMetadata(row) {
  return {
    peer: row.peer,
    authorizationId: row.authorization_id,
    packetHash: row.packet_hash,
    officer: row.officer,
    custodyId: row.custody_id,
    reportDigest: row.report_digest,
    grantId: row.grant_id,
    state: row.state,
    reason: row.reason,
    expires: row.expires,
    adoptedAt: row.adopted_at,
    revokedAt: row.revoked_at,
  };
}

export class CustodyIntake {
  constructor(db, identity, authority, reports) {
    this.db = db;
    this.identity = identity;
    this.authority = authority;
    this.reports = reports;
  }

  officerCard(institution) {
    const row = this.db.one('SELECT * FROM officers WHERE institution=?', id(institution));
    ensure(row, 'UNKNOWN_OFFICER', '授权员未在本机构登记');
    return parse(row.card);
  }

  heldRow(peer, custodyId) {
    return this.db.one('SELECT * FROM custody_in WHERE peer=? AND custody_id=?', id(peer), id(custodyId));
  }

  warrantRow(peer, authorizationId) {
    return this.db.one('SELECT * FROM warrants_in WHERE peer=? AND authorization_id=?',
      id(peer), id(authorizationId));
  }

  makeReceipt(kind, refId, packet, outcome, reason, now) {
    return custodyReceipt({
      kind, refId, packetHash: hash(packet), outcome, reason,
      identity: this.identity, to: packet.header.from, now,
    });
  }

  /* ------------------------------- 保管路来件 ------------------------------- */

  receiveCustody(packet, now) {
    const route = checkCustodyEnvelope(packet, this.authority.peer(packet.header.from, false),
      this.identity.institution);
    const header = route;
    const digest = hash(packet);
    const previous = this.heldRow(header.from, header.custodyId);
    // 已终局或仍在有效期内的 HELD 件按重放处理；已过期的滞留件允许重新评估为拒绝终局。
    if (previous && previous.packet_hash === digest && previous.state !== 'DEFERRED'
      && !(previous.state === 'HELD' && now >= previous.expires)) {
      return event(header.custodyId, { ...heldMetadata(previous), receipt: parse(previous.receipt) },
        { digest, replay: true });
    }
    const peerCard = this.authority.peer(header.from, false);
    const { inner } = openCustody(packet, this.identity, peerCard);
    ensure(!previous || previous.packet_hash === digest, 'CUSTODY_CONFLICT', '同一保管标识的密文不同');
    ensure(inner.custodyId === header.custodyId, 'CUSTODY_SCOPE', '保管标识内外不一致');
    const decision = this.evaluateCustody(header, inner, now);
    const receiptOutcome = decision.outcome === 'APPLIED' ? 'HELD' : decision.outcome;
    const receipt = this.makeReceipt('CUSTODY', header.custodyId, packet,
      receiptOutcome, decision.reason, now);
    this.db.run(`INSERT INTO custody_in(peer,custody_id,packet_hash,packet,grant_id,report_digest,report,version,
      referral,subject,purpose,state,reason,created,expires,receipt)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(peer,custody_id) DO UPDATE SET packet=excluded.packet,state=excluded.state,
      reason=excluded.reason,receipt=excluded.receipt`,
    header.from, header.custodyId, digest, json(packet), inner.grantId, inner.reportDigest,
    inner.report.report, inner.report.version, inner.report.referral, inner.report.subject, inner.purpose,
    decision.outcome === 'APPLIED' ? 'HELD' : decision.outcome,
    decision.reason, now, header.expires, json(receipt));
    const row = this.heldRow(header.from, header.custodyId);
    let adoptionReceipt = null;
    if (decision.outcome === 'APPLIED' && decision.warrant) {
      const adopted = this.unsealWith(row, decision.warrant, now);
      // 自动解封由保管路触发，另为关联授权令签发一张 WARRANT/ADOPTED 回执，
      // 让发送侧能够把授权事实推进到正式采用。
      adoptionReceipt = custodyReceipt({
        kind: 'WARRANT',
        refId: decision.warrant.authorization_id,
        packetHash: decision.warrant.packet_hash,
        outcome: 'ADOPTED',
        reason: adopted.reason,
        identity: this.identity,
        to: header.from,
        now,
      });
    }
    return event(header.custodyId,
      { ...heldMetadata(this.heldRow(header.from, header.custodyId)), receipt, adoptionReceipt },
      { digest, ...decision });
  }

  evaluateCustody(header, inner, now) {
    ensure(header.expires - header.issued <= maximumCustodyTtl, 'FORMAT', '保管密封有效期超出上限');
    if (now >= header.expires) {
      return { outcome: 'REJECTED', reason: 'EXPIRED' };
    }
    if (header.issued > now + 300_000) {
      return { outcome: 'DEFERRED', reason: 'FUTURE_ISSUED' };
    }
    const grant = this.authority.grant(inner.grantId, 'in');
    const violation = this.authority.activeGrant(grant, {
      peer: header.from,
      subject: inner.report.subject,
      referral: inner.report.referral,
      purpose: inner.purpose,
    }, now);
    if (violation) {
      if (violation === 'UNKNOWN_GRANT' || (violation === 'GRANT_WINDOW' && now < grant.starts)) {
        return { outcome: 'DEFERRED', reason: violation };
      }
      return { outcome: 'REJECTED', reason: violation };
    }
    const waiting = this.db.one(
      "SELECT * FROM warrants_in WHERE peer=? AND custody_id=? AND state='WARRANT_HELD'",
      header.from, header.custodyId);
    if (waiting) {
      return { outcome: 'APPLIED', reason: 'BOTH_PATHS_READY', warrant: waiting };
    }
    return { outcome: 'HELD', reason: 'CUSTODY_HELD' };
  }

  /* ------------------------------- 授权路来件 ------------------------------- */

  receiveWarrant(packet, now) {
    const header = checkWarrantEnvelope(packet, this.authority.peer(packet.header.from, false),
      this.identity.institution);
    const digest = hash(packet);
    const previous = this.warrantRow(header.from, header.authorizationId);
    if (previous && previous.state === 'REVOKED') {
      const receipt = this.makeReceipt('WARRANT', header.authorizationId, packet,
        'REJECTED', 'AUTHORIZATION_REVOKED', now);
      return event(header.authorizationId,
        { ...warrantMetadata(previous), receipt }, { outcome: 'REJECTED', reason: 'AUTHORIZATION_REVOKED' });
    }
    if (previous && previous.packet_hash === digest
      && !['DEFERRED'].includes(previous.state)) {
      return event(header.authorizationId, { ...warrantMetadata(previous), receipt: parse(previous.receipt) },
        { digest, replay: true });
    }
    const peerCard = this.authority.peer(header.from, false);
    const { inner } = openWarrant(packet, this.identity, peerCard);
    ensure(inner.authorizationId === header.authorizationId, 'AUTHORIZATION_SCOPE', '授权标识内外不一致');
    validateSignerCard(inner.officer);
    const officerRow = this.db.one('SELECT * FROM officers WHERE institution=?', inner.officer.institution);
    ensure(officerRow, 'UNKNOWN_OFFICER', '授权员未在本机构登记');
    const officer = parse(officerRow.card);
    ensure(officer.signPublic === inner.officer.signPublic, 'OFFICER_CONFLICT', '授权员公钥与登记不一致');
    verifyDecision(inner.decision, inner.signature, officer);
    ensure(inner.decision.authorizationId === inner.authorizationId
      && inner.decision.reportDigest === inner.reportDigest
      && inner.decision.target === this.identity.institution, 'AUTHORIZATION_SCOPE',
      '授权决定未明确指向本机构或该原件');
    ensure(inner.decision.validUntil > now && header.expires <= inner.decision.validUntil + 1,
      'AUTHORIZATION_WINDOW', '授权决定不在有效期内');
    const evaluation = this.evaluateWarrant(header, inner, now);
    const receiptOutcome = evaluation.outcome === 'APPLIED' ? 'ADOPTED' : evaluation.outcome;
    const receipt = this.makeReceipt('WARRANT', header.authorizationId, packet,
      receiptOutcome, evaluation.reason, now);
    const storedState = evaluation.outcome === 'APPLIED' ? 'ADOPTED'
      : evaluation.outcome === 'HELD' ? 'WARRANT_HELD' : evaluation.outcome;
    this.db.run(`INSERT INTO warrants_in(peer,authorization_id,packet_hash,packet,officer,custody_id,
      report_digest,grant_id,state,reason,created,expires,receipt)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(peer,authorization_id) DO UPDATE SET packet=excluded.packet,state=excluded.state,
      reason=excluded.reason,receipt=excluded.receipt`,
    header.from, header.authorizationId, digest, json(packet), inner.officer.institution, inner.custodyId,
    inner.reportDigest, inner.grantId, storedState,
    evaluation.reason, now, header.expires, json(receipt));
    const row = this.warrantRow(header.from, header.authorizationId);
    if (evaluation.outcome === 'APPLIED') {
      this.unsealWith(this.heldRow(header.from, inner.custodyId), row, now);
    }
    return event(header.authorizationId,
      { ...warrantMetadata(this.warrantRow(header.from, header.authorizationId)), receipt },
      { digest, ...evaluation });
  }

  evaluateWarrant(header, inner, now) {
    if (now >= header.expires) {
      return { outcome: 'REJECTED', reason: 'EXPIRED' };
    }
    const held = this.heldRow(header.from, inner.custodyId);
    if (!held) {
      return { outcome: 'WARRANT_HELD', reason: 'CUSTODY_NOT_ARRIVED' };
    }
    if (held.state === 'REJECTED') {
      return { outcome: 'REJECTED', reason: 'CUSTODY_REJECTED' };
    }
    if (held.report_digest !== inner.reportDigest) {
      return { outcome: 'REJECTED', reason: 'REPORT_DIGEST_MISMATCH' };
    }
    const grant = this.authority.grant(inner.grantId, 'in');
    const violation = this.authority.activeGrant(grant, {
      peer: header.from,
      subject: held.subject,
      referral: held.referral,
      purpose: held.purpose,
    }, now);
    if (violation) {
      if (violation === 'UNKNOWN_GRANT' || (violation === 'GRANT_WINDOW' && now < grant.starts)) {
        return { outcome: 'DEFERRED', reason: violation };
      }
      return { outcome: 'REJECTED', reason: violation };
    }
    if (grant.used >= grant.allowance) {
      return { outcome: 'REJECTED', reason: 'GRANT_LIMIT' };
    }
    return { outcome: 'APPLIED', reason: 'BOTH_PATHS_READY' };
  }

  /* ------------------------------- 撤销通知 ------------------------------- */

  receiveRevocation(input, now) {
    shape(input, ['peer', 'officer', 'notice', 'signature']);
    const peer = id(input.peer);
    this.authority.peer(peer, false);
    const officerCard = this.officerCard(input.officer);
    const notice = verifyRevocation(input.notice, input.signature, officerCard);
    ensure(notice.target === this.identity.institution, 'ROUTE', '撤销通知不是发给本机构');
    const row = this.warrantRow(peer, notice.authorizationId);
    let outcome;
    let reason;
    if (row && row.state === 'ADOPTED') {
      outcome = 'REVOKE_STANDING';
      reason = 'ALREADY_ADOPTED';
    } else if (row) {
      this.db.run("UPDATE warrants_in SET state='REVOKED',reason=?,revoked_at=? WHERE peer=? AND authorization_id=?",
        notice.reason, now, peer, notice.authorizationId);
      outcome = 'REVOKED';
      reason = 'AUTHORIZATION_REVOKED';
    } else {
      ensure(notice.custodyId === null || id(notice.custodyId), 'FORMAT', '保管标识格式无效');
      this.db.run(`INSERT INTO warrants_in(peer,authorization_id,packet_hash,packet,officer,custody_id,
        report_digest,grant_id,state,reason,created,expires,receipt,revoked_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      peer, notice.authorizationId, digestOf(notice), null, input.officer, notice.custodyId,
      notice.reportDigest, notice.grantId, 'REVOKED', 'AUTHORIZATION_REVOKED', now, now,
      json({ standalone: true }), now);
      outcome = 'REVOKED';
      reason = 'AUTHORIZATION_REVOKED';
    }
    const receipt = custodyReceipt({
      kind: 'REVOCATION', refId: notice.authorizationId, packetHash: digestOf(input.notice),
      outcome, reason, identity: this.identity, to: peer, now,
    });
    return event(notice.authorizationId, { outcome, reason, receipt }, { notice });
  }

  /* ------------------------------- 解封与正式收取 ------------------------------- */

  unsealWith(held, warrant, now) {
    const custodyPacket = parse(held.packet);
    const warrantPacket = parse(warrant.packet);
    const { inner: custodyInner } = openCustody(custodyPacket, this.identity,
      this.authority.peer(held.peer, false));
    const { inner: warrantInner } = openWarrant(warrantPacket, this.identity,
      this.authority.peer(warrant.peer, false));
    ensure(custodyInner.reportDigest === warrantInner.reportDigest
      && held.custody_id === warrant.custody_id, 'REPORT_DIGEST_MISMATCH', '授权未指向该原件');
    const releaseKey = Buffer.from(warrantInner.release, 'base64');
    const report = openReportLayers({
      layers: {
        reportDigest: custodyInner.reportDigest,
        sealedReport: custodyInner.sealedReport,
        dekWrap: custodyInner.dekWrap,
      },
      custodyId: held.custody_id,
      target: this.identity.institution,
      releaseKey,
    });
    const result = this.reports.decide(report, held.peer, held.custody_id, held.grant_id, now, 'CUSTODY');
    ensure(result.outcome !== 'REJECTED', result.reason, '解封报告未通过修订链核验');
    if (result.outcome === 'APPLIED') {
      this.authority.consume(this.authority.requireGrant(held.grant_id, 'in'));
      this.db.run("UPDATE custody_in SET state='ADOPTED',reason='REPORT_ADOPTED',adopted_at=? WHERE peer=? AND custody_id=?",
        now, held.peer, held.custody_id);
    }
    // APPLIED 与 ALREADY_CURRENT 都表示该原件已正式采用，授权令随之终局，重复解封不重复扣额度。
    this.db.run("UPDATE warrants_in SET state='ADOPTED',reason='REPORT_ADOPTED',adopted_at=COALESCE(adopted_at,?) WHERE peer=? AND authorization_id=?",
      now, warrant.peer, warrant.authorization_id);
    if (held.state !== 'ADOPTED') {
      this.db.run("UPDATE custody_in SET state='ADOPTED',reason='REPORT_ADOPTED',adopted_at=COALESCE(adopted_at,?) WHERE peer=? AND custody_id=?",
        now, held.peer, held.custody_id);
    }
    return result;
  }

  unseal(input, now) {
    shape(input, ['peer', 'custodyId']);
    const held = this.heldRow(input.peer, input.custodyId);
    ensure(held, 'UNKNOWN_CUSTODY', '保管件尚未到达');
    ensure(held.state !== 'REJECTED', 'CUSTODY_STATE', '保管件已被拒绝');
    if (held.state === 'ADOPTED') {
      return event(input.custodyId, heldMetadata(held), { replay: true });
    }
    const warrant = this.db.one(
      "SELECT * FROM warrants_in WHERE peer=? AND custody_id=? AND state='WARRANT_HELD'",
      held.peer, held.custody_id);
    ensure(warrant, 'WARRANT_MISSING', '没有可用于该原件的有效授权令');
    const grant = this.authority.requireGrant(held.grant_id, 'in');
    const violation = this.authority.activeGrant(grant, {
      peer: held.peer, subject: held.subject, referral: held.referral, purpose: held.purpose,
    }, now, { consume: true });
    ensure(!violation, violation, '本地许可不允许解封');
    const result = this.unsealWith(held, warrant, now);
    return event(input.custodyId,
      { ...heldMetadata(this.heldRow(held.peer, held.custody_id)), decision: result },
      result);
  }

  /* ------------------------------- 重审与查询 ------------------------------- */

  retryCustody(input, now) {
    shape(input, ['peer', 'custodyId']);
    const row = this.heldRow(input.peer, input.custodyId);
    ensure(row, 'UNKNOWN_CUSTODY', '保管件不存在');
    if (row.state !== 'DEFERRED') {
      return event(input.custodyId, { ...heldMetadata(row), receipt: parse(row.receipt) });
    }
    return this.receiveCustody(parse(row.packet), now);
  }

  retryWarrant(input, now) {
    shape(input, ['peer', 'authorizationId']);
    const row = this.warrantRow(input.peer, input.authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权令不存在');
    if (row.state !== 'DEFERRED') {
      return event(input.authorizationId, { ...warrantMetadata(row), receipt: parse(row.receipt) });
    }
    return this.receiveWarrant(parse(row.packet), now);
  }

  // 到期清扫：把滞留的 HELD/DEFERRED 保管件与 DEFERRED 授权令重审为终局（通常为 EXPIRED 拒绝）。
  expire(peer, now, limit) {
    const custodyRows = this.db.all(`SELECT * FROM custody_in WHERE state IN ('HELD','DEFERRED') AND expires<=?
      AND (? IS NULL OR peer=?) ORDER BY expires,custody_id LIMIT ?`, now, peer, peer, limit);
    const receipts = custodyRows.map((row) => this.receiveCustody(parse(row.packet), now).value);
    const warrantRows = this.db.all(`SELECT * FROM warrants_in WHERE state='DEFERRED' AND expires<=?
      AND (? IS NULL OR peer=?) ORDER BY expires,authorization_id LIMIT ?`, now, peer, peer, limit);
    const warrantReceipts = warrantRows.map((row) => this.receiveWarrant(parse(row.packet), now).value);
    return { receipts, warrantReceipts };
  }

  listHeld(query = {}) {
    shape(query, [], ['peer', 'state', 'limit']);
    const peer = query.peer === undefined ? null : id(query.peer);
    const state = query.state ?? null;
    ensure(state === null || ['HELD', 'DEFERRED', 'ADOPTED', 'REJECTED'].includes(state),
      'FORMAT', '未知保管状态');
    const limit = Number(query.limit ?? 100);
    return this.db.all(`SELECT * FROM custody_in WHERE (? IS NULL OR peer=?) AND (? IS NULL OR state=?)
      ORDER BY created,custody_id LIMIT ?`, peer, peer, state, state, limit).map(heldMetadata);
  }

  heldDetail(query) {
    shape(query, ['peer', 'custodyId']);
    const row = this.heldRow(query.peer, query.custodyId);
    ensure(row, 'UNKNOWN_CUSTODY', '保管件不存在');
    return { ...heldMetadata(row), receipt: parse(row.receipt) };
  }

  listWarrants(query = {}) {
    shape(query, [], ['peer', 'state', 'limit']);
    const peer = query.peer === undefined ? null : id(query.peer);
    const state = query.state ?? null;
    ensure(state === null || ['WARRANT_HELD', 'DEFERRED', 'ADOPTED', 'REVOKED', 'REJECTED'].includes(state),
      'FORMAT', '未知授权令状态');
    const limit = Number(query.limit ?? 100);
    return this.db.all(`SELECT * FROM warrants_in WHERE (? IS NULL OR peer=?) AND (? IS NULL OR state=?)
      ORDER BY created,authorization_id LIMIT ?`, peer, peer, state, state, limit).map(warrantMetadata);
  }

  warrantDetail(query) {
    shape(query, ['peer', 'authorizationId']);
    const row = this.warrantRow(query.peer, query.authorizationId);
    ensure(row, 'UNKNOWN_AUTHORIZATION', '授权令不存在');
    return { ...warrantMetadata(row), receipt: parse(row.receipt) };
  }

  custodyStatus(query) {
    shape(query, ['peer', 'custodyId']);
    const row = this.heldRow(query.peer, query.custodyId);
    if (!row) {
      return { peer: query.peer, custodyId: query.custodyId, present: false };
    }
    return { present: true, ...heldMetadata(row) };
  }
}
