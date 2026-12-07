import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes, sign, verify,
} from 'node:crypto';
import {
  base64, canonical, ensure, hash, id, int, loadKey, shape,
} from './wire.js';
import { DeskError } from './wire.js';

const custodyProtocol = 'custody-envelope/1';
const warrantProtocol = 'release-warrant/1';
const decisionProtocol = 'officer-decision/1';
const revocationProtocol = 'release-revocation/1';
const receiptProtocol = 'custody-receipt/1';
const dekContextProtocol = 'dek-wrap/1';
const reportContextProtocol = 'custody-report/1';

export const custodyReasons = {
  held: ['HELD', 'CUSTODY_HELD'],
  adopted: ['ADOPTED', 'REPORT_ADOPTED'],
  warrantHeld: ['WARRANT_HELD', 'WARRANT_HELD'],
  revokeStanding: ['REVOKE_STANDING', 'ALREADY_ADOPTED'],
};

function b64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function edSign(protocol, data, privateEncoded) {
  return sign(null, Buffer.from(canonical([protocol, data])), loadKey(privateEncoded, 'ed25519', true))
    .toString('base64');
}

function edCheck(protocol, data, signature, publicEncoded) {
  ensure(verify(null, Buffer.from(canonical([protocol, data])), loadKey(publicEncoded, 'ed25519'),
    base64(signature, 64)), 'SIGNATURE', '授权签名不匹配');
}

function validateTimedHeader(header, idField) {
  shape(header, ['from', 'to', idField, 'issued', 'expires', 'ephemeral', 'nonce']);
  id(header.from);
  id(header.to);
  id(header[idField]);
  int(header.issued);
  int(header.expires);
  ensure(header.expires > header.issued, 'FORMAT', '密封件无有效期');
  loadKey(header.ephemeral, 'x25519');
  base64(header.nonce, 12);
}

function eciesKey(privateKey, publicKey, protocol, header) {
  let shared;
  try {
    shared = diffieHellman({ privateKey, publicKey });
  } catch {
    throw new DeskError('KEY', '不能建立点对点密封密钥');
  }
  return Buffer.from(hkdfSync('sha256', shared, base64(header.nonce, 12),
    Buffer.from(canonical([protocol, header])), 32));
}

function eciesSeal(protocol, header, inner, from, to) {
  const pair = generateKeyPairSync('x25519');
  header.ephemeral = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  header.nonce = randomBytes(12).toString('base64');
  const bytes = Buffer.from(canonical(inner));
  ensure(bytes.length <= 65_536, 'FORMAT', '密封信封大小超出上限');
  const key = eciesKey(pair.privateKey, loadKey(to.boxPublic, 'x25519'), protocol, header);
  const cipher = createCipheriv('aes-256-gcm', key, base64(header.nonce, 12));
  cipher.setAAD(Buffer.from(canonical(header)));
  const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]).toString('base64');
  const body = { header, ciphertext, tag: cipher.getAuthTag().toString('base64') };
  return { protocol, ...body, signature: edSign(protocol, body, from.signPrivate) };
}

function eciesOpen(packet, protocol, idField, receiver, senderCard) {
  shape(packet, ['protocol', 'header', 'ciphertext', 'tag', 'signature']);
  ensure(packet.protocol === protocol, 'FORMAT', '无法识别密封件版本');
  const header = packet.header;
  validateTimedHeader(header, idField);
  ensure(header.to === receiver.institution && header.from === senderCard.institution,
    'ROUTE', '密封件机构绑定不符');
  const body = { header, ciphertext: packet.ciphertext, tag: packet.tag };
  edCheck(protocol, body, packet.signature, senderCard.signPublic);
  const key = eciesKey(loadKey(receiver.boxPrivate, 'x25519', true),
    loadKey(header.ephemeral, 'x25519'), protocol, header);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, base64(header.nonce, 12));
    decipher.setAAD(Buffer.from(canonical(header)));
    decipher.setAuthTag(base64(packet.tag, 16));
    const bytes = Buffer.concat([decipher.update(base64(packet.ciphertext, 1, 65_536)), decipher.final()]);
    return { header, inner: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
  } catch {
    throw new DeskError('SEALED_DATA', '密文认证或正文解码失败');
  }
}

function envelopeCheck(packet, protocol, idField, senderCard, receiverInstitution) {
  shape(packet, ['protocol', 'header', 'ciphertext', 'tag', 'signature']);
  ensure(packet.protocol === protocol, 'FORMAT', '无法识别密封件版本');
  const header = packet.header;
  validateTimedHeader(header, idField);
  ensure(header.to === receiverInstitution && header.from === senderCard.institution,
    'ROUTE', '密封件机构绑定不符');
  edCheck(protocol, { header, ciphertext: packet.ciphertext, tag: packet.tag },
    packet.signature, senderCard.signPublic);
  return header;
}

/* ------------------------- 授权员签名身份（仅签名，无密封钥） ------------------------- */

function exportSigning(key, privateKey) {
  return key.export({ type: privateKey ? 'pkcs8' : 'spki', format: 'der' }).toString('base64');
}

export function newSignerIdentity(institution) {
  const pair = generateKeyPairSync('ed25519');
  return {
    institution: id(institution),
    signPublic: exportSigning(pair.publicKey, false),
    signPrivate: exportSigning(pair.privateKey, true),
  };
}

export function signerCard(identity) {
  return { institution: identity.institution, signPublic: identity.signPublic };
}

export function validateSignerCard(input) {
  shape(input, ['institution', 'signPublic']);
  id(input.institution);
  loadKey(input.signPublic, 'ed25519');
  return input;
}

export function validateSignerIdentity(input) {
  shape(input, ['institution', 'signPublic', 'signPrivate']);
  validateSignerCard(signerCard(input));
  const privateKey = loadKey(input.signPrivate, 'ed25519', true);
  ensure(exportSigning(createPublicKey(privateKey), false) === input.signPublic, 'KEY', '公私钥不匹配');
  return input;
}

/* ------------------------------ 双层报告密封 ------------------------------ */

export function newReleaseKey() {
  return randomBytes(32);
}

function gcm(operation, key, context, blob) {
  const nonce = randomBytes(12);
  const aad = Buffer.from(canonical(context));
  if (operation === 'encrypt') {
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(blob), cipher.final()]);
    return { nonce: b64(nonce), tag: cipher.getAuthTag().toString('base64'), ciphertext: b64(ciphertext) };
  }
  const decipher = createDecipheriv('aes-256-gcm', key, base64(blob.nonce, 12));
  decipher.setAAD(aad);
  decipher.setAuthTag(base64(blob.tag, 16));
  return Buffer.concat([decipher.update(base64(blob.ciphertext, 1, 65_536)), decipher.final()]);
}

function dekContext(custodyId, reportDigest, target) {
  return [dekContextProtocol, { custodyId, reportDigest, target }];
}

function reportContext(custodyId, reportDigest) {
  return [reportContextProtocol, { custodyId, reportDigest }];
}

export function sealReportLayers({ report, custodyId, target, releaseKey, dek }) {
  const reportDigest = hash(report);
  const sealedReport = gcm('encrypt', dek, reportContext(custodyId, reportDigest),
    Buffer.from(canonical(report), 'utf8'));
  const dekWrap = gcm('encrypt', releaseKey, dekContext(custodyId, reportDigest, target), dek);
  return { reportDigest, sealedReport, dekWrap };
}

export function openReportLayers({ layers, custodyId, target, releaseKey }) {
  const { reportDigest, sealedReport, dekWrap } = layers;
  let dek;
  try {
    dek = gcm('decrypt', releaseKey, dekContext(custodyId, reportDigest, target), dekWrap);
  } catch {
    throw new DeskError('RELEASE_KEY', '解封密钥不能打开该原件的密钥封装');
  }
  let bytes;
  try {
    bytes = gcm('decrypt', dek, reportContext(custodyId, reportDigest), sealedReport);
  } catch {
    throw new DeskError('SEALED_DATA', '报告密文认证失败');
  }
  let report;
  try {
    report = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new DeskError('SEALED_DATA', '报告正文解码失败');
  }
  ensure(hash(report) === reportDigest, 'INTEGRITY', '解封报告与绑定摘要不一致');
  return report;
}

/* ------------------------------ 保管路密封件 ------------------------------ */

export function sealCustody({ custodyId, expires, now, inner, from, to }) {
  const header = { from: from.institution, to: to.institution, custodyId: id(custodyId), issued: now, expires };
  return eciesSeal(custodyProtocol, header, inner, from, to);
}

export function openCustody(packet, receiver, senderCard) {
  return eciesOpen(packet, custodyProtocol, 'custodyId', receiver, senderCard);
}

export function checkCustodyEnvelope(packet, senderCard, receiverInstitution) {
  return envelopeCheck(packet, custodyProtocol, 'custodyId', senderCard, receiverInstitution);
}

/* ------------------------------ 授权路密封件 ------------------------------ */

export function sealWarrant({ authorizationId, expires, now, inner, from, to }) {
  const header = {
    from: from.institution, to: to.institution, authorizationId: id(authorizationId), issued: now, expires,
  };
  return eciesSeal(warrantProtocol, header, inner, from, to);
}

export function openWarrant(packet, receiver, senderCard) {
  return eciesOpen(packet, warrantProtocol, 'authorizationId', receiver, senderCard);
}

export function checkWarrantEnvelope(packet, senderCard, receiverInstitution) {
  return envelopeCheck(packet, warrantProtocol, 'authorizationId', senderCard, receiverInstitution);
}

/* ------------------------------ 授权员决定书与撤销通知 ------------------------------ */

export function signDecision(decision, officerIdentity) {
  return edSign(decisionProtocol, decision, officerIdentity.signPrivate);
}

export function verifyDecision(decision, signature, officerCard) {
  edCheck(decisionProtocol, decision, signature, officerCard.signPublic);
  ensure(decision.status === 'CONFIRMED', 'AUTHORIZATION', '决定书未确认');
  return decision;
}

export function signRevocation(notice, officerIdentity) {
  return edSign(revocationProtocol, notice, officerIdentity.signPrivate);
}

export function verifyRevocation(notice, signature, officerCard) {
  edCheck(revocationProtocol, notice, signature, officerCard.signPublic);
  return notice;
}

/* ------------------------------ 保管路/授权路回执 ------------------------------ */

const receiptKinds = {
  CUSTODY: ['HELD', 'DEFERRED', 'REJECTED'],
  WARRANT: ['WARRANT_HELD', 'ADOPTED', 'DEFERRED', 'REJECTED'],
  REVOCATION: ['REVOKED', 'REVOKE_STANDING', 'REJECTED'],
};

function receiptBody(input) {
  shape(input, ['from', 'to', 'kind', 'refId', 'packetHash', 'outcome', 'reason', 'time']);
  id(input.from);
  id(input.to);
  ensure(Object.hasOwn(receiptKinds, input.kind), 'FORMAT', '回执类别无效');
  id(input.refId);
  ensure(/^[a-f0-9]{64}$/u.test(input.packetHash), 'FORMAT', '摘要格式无效');
  ensure(receiptKinds[input.kind].includes(input.outcome), 'FORMAT', '回执状态与类别不匹配');
  id(input.reason);
  int(input.time);
  return input;
}

export function custodyReceipt({ kind, refId, packetHash, outcome, reason, identity, to, now }) {
  const body = receiptBody({
    from: identity.institution, to, kind, refId, packetHash, outcome, reason, time: now,
  });
  return { protocol: receiptProtocol, body, signature: edSign(receiptProtocol, body, identity.signPrivate) };
}

export function checkCustodyReceipt(receipt, senderCard, receiverInstitution) {
  shape(receipt, ['protocol', 'body', 'signature']);
  ensure(receipt.protocol === receiptProtocol, 'FORMAT', '无法识别回执版本');
  const body = receiptBody(receipt.body);
  ensure(body.from === senderCard.institution && body.to === receiverInstitution,
    'ROUTE', '回执机构绑定不符');
  edCheck(receiptProtocol, body, receipt.signature, senderCard.signPublic);
  return body;
}

export function digestOf(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}
