import { checkEnvelope, checkReceipt, ensure, hash, publicCard } from '../exchange/wire.js';
import {
  checkCustodyEnvelope, checkCustodyReceipt, checkWarrantEnvelope, openCustody,
} from '../exchange/custody.js';
import { parse } from './database.js';

function integrity(condition, message) {
  ensure(condition, 'INTEGRITY', message);
}

function reconcileOutgoing(db, authority, identity) {
  let outgoing = 0;
  let offered = 0;
  let stopped = 0;
  let delivered = 0;
  for (const row of db.all('SELECT * FROM outgoing')) {
    outgoing++;
    const packet = parse(row.packet);
    const header = checkEnvelope(packet, publicCard(identity), row.peer);
    integrity(hash(packet) === row.packet_hash && header.message === row.message
      && header.from === identity.institution && header.to === row.peer
      && header.issued === row.created && header.expires === row.expires, '送件引用与密封件不符');
    if (row.offer_count > 0) {
      offered++;
    }
    integrity((row.offer_count === 0) === (row.offered_at === null), '送件取出次数与时间不符');
    const grant = authority.requireGrant(row.grant_id, 'out');
    const report = db.one('SELECT referral,subject FROM reports WHERE report=? AND version=?', row.report, row.version);
    integrity(grant.peer === row.peer && report?.referral === grant.referral && report.subject === grant.subject,
      '送件关联病例与本地许可不符');
    if (row.receipt !== null) {
      const body = checkReceipt(parse(row.receipt), authority.peer(row.peer, false), identity);
      integrity(body.message === row.message && body.packetHash === row.packet_hash && row.offer_count > 0,
        '送达回执并非当前送件的已取出密文');
      const state = ['APPLIED', 'ALREADY_CURRENT'].includes(body.outcome) ? 'DELIVERED' : body.outcome;
      integrity(row.state === state || (state === 'DEFERRED' && row.state === 'STOPPED'),
        '回执结果与送件状态不符');
    } else {
      integrity(['READY', 'OFFERED', 'STOPPED'].includes(row.state), '送件终态缺少回执');
    }
    if (row.stop_reason !== null) {
      stopped++;
    }
    if (row.state === 'DELIVERED') {
      delivered++;
    }
  }
  return { outgoing, offered, stopped, delivered };
}

function reconcileIncoming(db, authority, identity) {
  let incoming = 0;
  let deferred = 0;
  let applied = 0;
  for (const row of db.all('SELECT * FROM incoming')) {
    incoming++;
    const body = checkReceipt(parse(row.receipt), publicCard(identity), authority.peer(row.peer, false));
    integrity(body.message === row.message && body.packetHash === row.packet_hash
      && body.outcome === row.outcome && body.reason === row.reason && body.time === row.last_attempt,
    '收件回执与收件记录不符');
    if (row.outcome === 'DEFERRED') {
      deferred++;
      integrity(row.packet !== null && hash(parse(row.packet)) === row.packet_hash, '待重审密文已丢失或损坏');
      const header = checkEnvelope(parse(row.packet), authority.peer(row.peer, false), identity.institution);
      integrity(header.message === row.message && header.expires === row.expires, '待重审密封件的送件身份不符');
    } else {
      integrity(row.packet === null, '终态收件不应继续保留待重审密文');
    }
    const report = db.one('SELECT COUNT(*) AS total FROM received_reports WHERE peer=? AND source_message=?',
      row.peer, row.message);
    if (row.outcome === 'APPLIED') {
      applied++;
      integrity(report.total === 1, '正式收取回执缺少唯一的报告版本');
    } else {
      integrity(report.total === 0, '非正式应用收件关联了正式报告');
    }
  }
  return { incoming, deferred, applied };
}

function reconcileCustodyOut(db, authority, identity) {
  let prepared = 0;
  let held = 0;
  let adopted = 0;
  for (const row of db.all('SELECT * FROM custody_out')) {
    prepared++;
    const packet = parse(row.packet);
    const header = checkCustodyEnvelope(packet, publicCard(identity), row.peer);
    integrity(hash(packet) === row.packet_hash && header.custodyId === row.custody_id
      && header.from === identity.institution && header.to === row.peer
      && header.expires === row.expires, '保管送件引用与密封件不符');
    const grant = authority.requireGrant(row.grant_id, 'out');
    const report = db.one('SELECT referral,subject FROM reports WHERE report=? AND version=?',
      row.report, row.version);
    integrity(grant.peer === row.peer && report?.referral === grant.referral
      && report.subject === grant.subject, '保管送件关联病例与本地许可不符');
    if (row.held_at !== null) {
      held++;
      integrity(row.held_receipt !== null, '保管事实缺少保管回执');
      const body = checkCustodyReceipt(parse(row.held_receipt), authority.peer(row.peer, false),
        identity.institution);
      integrity(body.kind === 'CUSTODY' && body.refId === row.custody_id
        && body.packetHash === row.packet_hash, '保管回执与保管送件不符');
    }
    if (row.adopted_at !== null) {
      adopted++;
      integrity(row.adopt_receipt !== null, '正式采用缺少授权路回执');
      const body = checkCustodyReceipt(parse(row.adopt_receipt), authority.peer(row.peer, false),
        identity.institution);
      integrity(body.kind === 'WARRANT' && body.outcome === 'ADOPTED', '正式采用回执状态不符');
    }
  }
  return { prepared, held, adopted };
}

function reconcileCustodyIn(db, authority, identity) {
  let held = 0;
  let adopted = 0;
  for (const row of db.all('SELECT * FROM custody_in')) {
    const packet = parse(row.packet);
    const header = checkCustodyEnvelope(packet, authority.peer(row.peer, false), identity.institution);
    integrity(header.custodyId === row.custody_id && hash(packet) === row.packet_hash,
      '保管收件密封件与记录不符');
    const { inner } = openCustody(packet, identity, authority.peer(row.peer, false));
    integrity(inner.reportDigest === row.report_digest && inner.grantId === row.grant_id
      && inner.custodyId === row.custody_id, '保管收件原件摘要或绑定与密封件不一致');
    const receipt = checkCustodyReceipt(parse(row.receipt), publicCard(identity),
      authority.peer(row.peer, false).institution);
    integrity(receipt.kind === 'CUSTODY' && receipt.refId === row.custody_id
      && receipt.packetHash === row.packet_hash, '保管收件回执与记录不符');
    if (row.state === 'HELD' || row.state === 'DEFERRED') {
      held++;
      const count = db.one("SELECT COUNT(*) AS total FROM received_reports WHERE source_kind='CUSTODY' AND source_message=?",
        row.custody_id);
      integrity(count.total === 0, '未解封保管件不应存在正式报告');
    }
    if (row.state === 'ADOPTED') {
      adopted++;
      integrity(row.adopted_at !== null, '已解封保管件缺少解封时间');
      const count = db.one("SELECT COUNT(*) AS total FROM received_reports WHERE source_kind='CUSTODY' AND source_message=?",
        row.custody_id);
      integrity(count.total === 1, '解封保管件缺少唯一正式报告');
    }
  }
  for (const row of db.all('SELECT * FROM warrants_in')) {
    if (row.packet !== null) {
      const header = checkWarrantEnvelope(parse(row.packet), authority.peer(row.peer, false), identity.institution);
      integrity(header.authorizationId === row.authorization_id && hash(parse(row.packet)) === row.packet_hash,
        '授权令密封件与记录不符');
    }
    if (row.state === 'ADOPTED') {
      const custody = db.one('SELECT state FROM custody_in WHERE peer=? AND custody_id=?',
        row.peer, row.custody_id);
      integrity(custody && custody.state === 'ADOPTED', '授权令标记采用但保管件未解封');
    }
    if (row.state === 'REVOKED') {
      integrity(row.revoked_at !== null, '撤销授权令缺少撤销时间');
    }
  }
  return { held, adopted };
}

function reconcileAuthorizations(db, authority) {
  for (const row of db.all('SELECT * FROM authorizations')) {
    const custody = db.one('SELECT * FROM custody_out WHERE custody_id=?', row.custody_id);
    integrity(custody && custody.report_digest === row.report_digest && custody.peer === row.peer,
      '授权与保管原件绑定不一致');
    if (row.state === 'WARRANTED' || row.state === 'ADOPTED') {
      integrity(row.warrant !== null && row.warrant_packet_hash !== null && row.decision !== null,
        '已签发授权缺少授权令或决定书');
    }
    if (row.state === 'ADOPTED') {
      integrity(custody.state === 'ADOPTED', '授权标记采用但保管送件未采用');
    }
    if (row.state === 'CANCELLED') {
      integrity(row.warrant === null, '已取消授权不应发出授权令');
    }
  }
}

function verifyReportChains(rows, received) {
  let previous;
  for (const row of rows) {
    const report = {
      report: row.report,
      version: row.version,
      referral: row.referral,
      subject: row.subject,
      content: parse(row.content),
      previous: row.previous,
      signedAt: row.signed_at,
      issuer: row.issuer,
    };
    integrity(hash(report) === row.content_hash, '报告内容摘要不符');
    const same = previous && previous.report === row.report && (!received || previous.peer === row.peer);
    if (same) {
      integrity(row.version === previous.version + 1 && row.previous === previous.content_hash
        && row.referral === previous.referral && row.subject === previous.subject
        && row.signed_at >= previous.signed_at, '报告修订链不连续');
    } else {
      integrity(row.version === 1 && row.previous === null, '报告修订链缺少起点');
    }
    previous = row;
  }
  return rows.length;
}

export function reconcile(db, authority, identity) {
  return db.read(() => {
    const audit = db.verifyAudit();
    const send = reconcileOutgoing(db, authority, identity);
    const receive = reconcileIncoming(db, authority, identity);
    const custodySend = reconcileCustodyOut(db, authority, identity);
    const custodyReceive = reconcileCustodyIn(db, authority, identity);
    reconcileAuthorizations(db, authority);
    const issuedVersions = verifyReportChains(db.all('SELECT * FROM reports ORDER BY report,version'), false);
    const receivedVersions = verifyReportChains(db.all('SELECT * FROM received_reports ORDER BY peer,report,version'), true);
    for (const grant of authority.listGrants()) {
      if (grant.direction === 'out') {
        const envelopes = db.one('SELECT COUNT(*) AS total FROM outgoing WHERE grant_id=?', grant.id);
        const custodies = db.one('SELECT COUNT(*) AS total FROM custody_out WHERE grant_id=?', grant.id);
        integrity(envelopes.total + custodies.total === grant.used, '发送许可计数与密封记录不一致');
      } else {
        const count = db.one('SELECT COUNT(*) AS total FROM received_reports WHERE grant_id=?', grant.id);
        integrity(count.total === grant.used, '接收许可计数与正式收取记录不一致');
      }
    }
    for (const row of db.all('SELECT peer,grant_id,referral,subject FROM received_reports')) {
      const grant = authority.requireGrant(row.grant_id, 'in');
      integrity(grant.peer === row.peer && grant.referral === row.referral && grant.subject === row.subject,
        '正式收取关联许可范围不一致');
    }
    integrity(receivedVersions === receive.applied + custodyReceive.adopted,
      '正式报告版本与有效收取次数不符');
    return { audit, send, receive, custodySend, custodyReceive, issuedVersions, receivedVersions };
  });
}
