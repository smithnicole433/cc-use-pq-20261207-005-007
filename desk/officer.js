import { Database, event } from './database.js';
import { OFFICER_SCHEMA } from './database.js';
import { ensure, hash, id, int, shape, text } from '../exchange/wire.js';
import {
  signDecision, signRevocation, signerCard, validateSignerIdentity,
} from '../exchange/custody.js';

function decisionShape(input) {
  shape(input, ['authorizationId', 'target', 'custodyId', 'reportDigest', 'grantId',
    'referral', 'subject', 'purpose', 'validUntil']);
  id(input.authorizationId);
  id(input.target);
  if (input.custodyId !== null) {
    id(input.custodyId);
  }
  ensure(/^[a-f0-9]{64}$/u.test(input.reportDigest), 'FORMAT', '报告摘要格式无效');
  id(input.grantId);
  id(input.referral);
  id(input.subject);
  ensure(['consultation', 'continuity'].includes(input.purpose), 'FORMAT', '转诊用途无效');
  int(input.validUntil);
}

export class OfficerDesk {
  constructor(path, identity, { clock = Date.now } = {}) {
    this.identity = Object.freeze({ ...validateSignerIdentity(identity) });
    this.db = new Database(path, identity.institution, hash(signerCard(identity)),
      { schema: OFFICER_SCHEMA });
    this.clock = clock;
  }

  close() {
    this.db.close();
  }

  change(name, operation) {
    const now = this.clock();
    return this.db.write(now, name, () => operation(now));
  }

  card() {
    return signerCard(this.identity);
  }

  review(input) {
    return this.change('officer-review', (now) => {
      decisionShape(input);
      const existing = this.row(input.authorizationId);
      ensure(!existing || existing.status === 'CONFIRMED', 'AUTHORIZATION_STATE',
        '已撤销的授权不能重新确认');
      if (existing) {
        ensure(existing.report_digest === input.reportDigest && existing.target === input.target
          && existing.grant_id === input.grantId && existing.custody_id === input.custodyId,
          'AUTHORIZATION_SCOPE', '授权标识已绑定其他原件或目标医院');
        return event(input.authorizationId, this.describe(existing));
      }
      const decision = {
        authorizationId: input.authorizationId,
        target: input.target,
        custodyId: input.custodyId,
        reportDigest: input.reportDigest,
        grantId: input.grantId,
        referral: input.referral,
        subject: input.subject,
        purpose: input.purpose,
        status: 'CONFIRMED',
        issuedAt: now,
        validUntil: input.validUntil,
      };
      const signature = signDecision(decision, this.identity);
      this.db.run(`INSERT INTO officer_decisions(authorization_id,target,custody_id,report_digest,grant_id,
        referral,subject,purpose,status,reason,signed_at,decision_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
      decision.authorizationId, decision.target, decision.custodyId, decision.reportDigest, decision.grantId,
      decision.referral, decision.subject, decision.purpose, 'CONFIRMED', null, now, hash(decision));
      return event(decision.authorizationId, { decision, signature });
    });
  }

  revoke(input) {
    return this.change('officer-revoke', (now) => {
      shape(input, ['authorizationId', 'reason']);
      text(input.reason, 300);
      const existing = this.row(input.authorizationId);
      ensure(existing, 'UNKNOWN_AUTHORIZATION', '授权不存在，不能撤销');
      if (existing.status === 'REVOKED') {
        ensure(input.reason === existing.reason, 'AUTHORIZATION_STATE', '撤销理由与既有记录不同');
        return event(input.authorizationId, { notice: this.notice(existing), signature: this.signatureOf(existing) });
      }
      const notice = {
        authorizationId: existing.authorization_id,
        target: existing.target,
        custodyId: existing.custody_id,
        reportDigest: existing.report_digest,
        grantId: existing.grant_id,
        status: 'REVOKED',
        reason: input.reason,
        revokedAt: now,
      };
      const signature = signRevocation(notice, this.identity);
      this.db.run('UPDATE officer_decisions SET status=?,reason=?,signed_at=? WHERE authorization_id=?',
        'REVOKED', input.reason, now, input.authorizationId);
      return event(input.authorizationId, { notice, signature });
    });
  }

  row(authorizationId) {
    return this.db.one('SELECT * FROM officer_decisions WHERE authorization_id=?', id(authorizationId));
  }

  notice(row) {
    return {
      authorizationId: row.authorization_id,
      target: row.target,
      custodyId: row.custody_id,
      reportDigest: row.report_digest,
      grantId: row.grant_id,
      status: 'REVOKED',
      reason: row.reason,
      revokedAt: row.signed_at,
    };
  }

  signatureOf(row) {
    return signRevocation(this.notice(row), this.identity);
  }

  describe(row) {
    return {
      authorizationId: row.authorization_id,
      target: row.target,
      custodyId: row.custody_id,
      reportDigest: row.report_digest,
      grantId: row.grant_id,
      status: row.status,
      signedAt: row.signed_at,
    };
  }

  list() {
    return this.db.all('SELECT * FROM officer_decisions ORDER BY signed_at,authorization_id')
      .map((row) => this.describe(row));
  }

  audit(query = {}) {
    shape(query, [], ['after', 'limit']);
    return this.db.audit(query.after, query.limit);
  }

  verify() {
    return this.db.read(() => this.db.verifyAudit());
  }
}
