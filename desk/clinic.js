import { Authority } from './authority.js';
import { Database, event } from './database.js';
import { Reports } from './reports.js';
import { Dispatch } from '../exchange/dispatch.js';
import { Intake } from '../exchange/intake.js';
import { CustodyDispatch } from '../exchange/custody-dispatch.js';
import { CustodyIntake } from '../exchange/custody-intake.js';
import { reconcile } from './reconcile.js';
import { referralView } from './case-view.js';
import { shape, validateIdentity, publicCard, hash, id, int } from '../exchange/wire.js';

export class ExchangeDesk {
  constructor(path, identity, { clock = Date.now } = {}) {
    this.identity = Object.freeze({ ...validateIdentity(identity) });
    this.db = new Database(path, identity.institution, hash(publicCard(identity)));
    this.clock = clock;
    this.authority = new Authority(this.db, identity.institution);
    this.reports = new Reports(this.db, identity.institution);
    this.dispatch = new Dispatch(this.db, this.identity, this.authority, this.reports);
    this.intake = new Intake(this.db, this.identity, this.authority, this.reports);
    this.custodyDispatch = new CustodyDispatch(this.db, this.identity, this.authority, this.reports);
    this.custodyIntake = new CustodyIntake(this.db, this.identity, this.authority, this.reports);
  }

  close() {
    this.db.close();
  }

  change(name, operation) {
    const now = this.clock();
    return this.db.write(now, name, () => operation(now));
  }

  card() {
    return publicCard(this.identity);
  }

  connect(card) {
    return this.change('peer-add', (now) => this.authority.addPeer(card, now));
  }

  disable(input) {
    return this.change('peer-disable', (now) => {
      const peer = this.authority.disablePeer(input, now);
      const stopped = this.dispatch.stopPeer(peer.institution, 'PEER_DISABLED');
      const custodyStopped = this.custodyDispatch.stopPeer(peer.institution, 'PEER_DISABLED');
      return event(peer.institution, { peer, stopped, custodyStopped },
        { reason: input.reason, stopped, custodyStopped });
    });
  }

  grant(input) {
    return this.change('grant-add', (now) => this.authority.addGrant(input, now));
  }

  withdraw(input) {
    return this.change('grant-withdraw', (now) => {
      const grant = this.authority.withdraw(input, now);
      const stopped = grant.direction === 'out' ? this.dispatch.stopGrant(grant.id, 'GRANT_WITHDRAWN') : 0;
      const custodyStopped = grant.direction === 'out'
        ? this.custodyDispatch.stopGrant(grant.id, 'GRANT_WITHDRAWN') : 0;
      return event(grant.id, { grant, stopped, custodyStopped },
        { direction: grant.direction, stopped, custodyStopped });
    });
  }

  issue(input) {
    return this.change('report-issue', (now) => this.reports.issue(input, now));
  }

  prepare(input) {
    return this.change('outgoing-prepare', (now) => this.dispatch.prepare(input, now));
  }

  offer(input) {
    shape(input, ['message']);
    return this.change('outgoing-offer', (now) => this.dispatch.offer(input.message, now));
  }

  receive(packet) {
    return this.change('incoming-receive', (now) => this.intake.receive(packet, now));
  }

  retry(input) {
    return this.change('incoming-retry', (now) => this.intake.retry(input, now));
  }

  expire(input = {}) {
    shape(input, [], ['peer', 'limit']);
    const peer = input.peer === undefined ? null : id(input.peer);
    const limit = int(input.limit ?? 100, 1, 500);
    return this.change('expiry-sweep', (now) => {
      if (peer !== null) {
        this.authority.peer(peer, false);
      }
      const stopped = this.dispatch.expire(peer, now, limit);
      const receipts = this.intake.expire(peer, now, limit);
      const custodyStopped = this.custodyDispatch.expire(peer, now, limit);
      const custodyExpired = this.custodyIntake.expire(peer, now, limit);
      return event(peer ?? this.identity.institution,
        { stopped, receipts, custodyStopped, custodyExpired }, {
          stopped,
          custodyStopped,
          closed: receipts.map(({ message, packetHash }) => ({ message, packetHash })),
        });
    });
  }

  acknowledge(receipt) {
    return this.change('receipt-record', (now) => this.dispatch.acceptReceipt(receipt, now));
  }

  /* --------------------------- 双路安全交付 --------------------------- */

  officerAdd(card) {
    return this.change('officer-add', (now) => this.custodyDispatch.addOfficer(card, now));
  }

  officers() {
    return this.custodyDispatch.listOfficers();
  }

  custodyPrepare(input) {
    return this.change('custody-prepare', (now) => this.custodyDispatch.prepareCustody(input, now));
  }

  custodyOffer(input) {
    return this.change('custody-offer', (now) => this.custodyDispatch.offerCustody(input, now));
  }

  custodyReceive(packet) {
    return this.change('custody-receive', (now) => this.custodyIntake.receiveCustody(packet, now));
  }

  custodyRetry(input) {
    return this.change('custody-retry', (now) => this.custodyIntake.retryCustody(input, now));
  }

  custodyAcknowledge(receipt) {
    return this.change('custody-receipt', (now) => this.custodyDispatch.acceptCustodyReceipt(receipt, now));
  }

  authorizationRequest(input) {
    return this.change('authorization-request', (now) => this.custodyDispatch.requestAuthorization(input, now));
  }

  authorizationReviewPacket(input) {
    shape(input, ['authorizationId']);
    return this.db.read(() => this.custodyDispatch.reviewPacket(input.authorizationId));
  }

  authorizationCancel(input) {
    return this.change('authorization-cancel', (now) => this.custodyDispatch.cancelAuthorization(input, now));
  }

  warrantIssue(input) {
    return this.change('warrant-issue', (now) => this.custodyDispatch.issueWarrant(input, now));
  }

  warrantReceive(packet) {
    return this.change('warrant-receive', (now) => this.custodyIntake.receiveWarrant(packet, now));
  }

  warrantRetry(input) {
    return this.change('warrant-retry', (now) => this.custodyIntake.retryWarrant(input, now));
  }

  revocationReceive(input) {
    return this.change('revocation-receive', (now) => this.custodyIntake.receiveRevocation(input, now));
  }

  revocationNotice(input) {
    return this.change('revocation-record', (now) => this.custodyDispatch.revocationNotice(input, now));
  }

  unseal(input) {
    return this.change('custody-unseal', (now) => this.custodyIntake.unseal(input, now));
  }

  custodyOutgoing(query = {}) {
    return this.custodyDispatch.listCustody(query);
  }

  custodyOutgoingDetail(query) {
    return this.custodyDispatch.custodyDetail(query);
  }

  custodyIncoming(query = {}) {
    return this.custodyIntake.listHeld(query);
  }

  custodyIncomingDetail(query) {
    return this.custodyIntake.heldDetail(query);
  }

  custodyStatus(query) {
    return this.db.read(() => this.custodyIntake.custodyStatus(query));
  }

  authorizations(query = {}) {
    return this.custodyDispatch.listAuthorizations(query);
  }

  authorizationDetail(query) {
    return this.custodyDispatch.authorizationDetail(query);
  }

  warrants(query = {}) {
    return this.custodyIntake.listWarrants(query);
  }

  warrantDetail(query) {
    return this.custodyIntake.warrantDetail(query);
  }

  deliveryFacts(query) {
    return this.db.read(() => this.custodyDispatch.deliveryFacts(query));
  }

  peers() {
    return this.authority.listPeers();
  }

  grants(query = {}) {
    shape(query, [], ['peer']);
    return this.authority.listGrants(query.peer);
  }

  outgoing(query = {}) {
    return this.dispatch.list(query);
  }

  outgoingDetail(query) {
    shape(query, ['message']);
    return this.dispatch.details(query.message);
  }

  incoming(query = {}) {
    return this.intake.list(query);
  }

  incomingDetail(query) {
    return this.intake.details(query);
  }

  report(query) {
    return this.reports.received(query);
  }

  referral(query) {
    return this.db.read(() => referralView(this.db, query));
  }

  timeline(query) {
    return this.reports.timeline(query);
  }

  audit(query = {}) {
    shape(query, [], ['after', 'limit']);
    return this.db.audit(query.after, query.limit);
  }

  verify() {
    return reconcile(this.db, this.authority, this.identity);
  }
}
