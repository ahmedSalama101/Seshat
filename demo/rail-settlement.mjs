// A settlement on the x402 rail, paid by a key you hold, so the payment half of SPEC §12.7 can be
// reproduced by anybody rather than believed.
//
// This is a demonstration, not part of the protocol: it signs an EIP-3009 authorization, hands it to
// a facilitator, and prints the transaction hash the facilitator broadcast. What it deliberately does
// not do is carry a key: the key file is yours, it is read here, and nothing about it is printed.
//
//   node demo/rail-settlement.mjs --key ./throwaway-key.json --payee 0x... --amount 10000
//
// The key file is JSON with `private_key_hex` (and optionally `address`, which is checked against the
// key so a mismatched file is refused rather than spending from an address you did not mean).
//
// Base Sepolia only. The script refuses any other chain id, and it refuses any asset other than the
// test USDC contract it names, because a demonstration that can be pointed at mainnet is a
// demonstration that will be.

import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const RPC = 'https://sepolia.base.org';
const FACILITATOR = 'https://x402.org/facilitator';
const USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const CHAIN_ID = 84532;

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const index = args.indexOf(`--${name}`);
  return index === -1 ? fallback : args[index + 1];
};

const keyPath = flag('key', null);
const payee = flag('payee', null);
const amount = flag('amount', '10000');
if (keyPath === null || payee === null) {
  console.error('usage: node demo/rail-settlement.mjs --key <key.json> --payee <0x address> [--amount 10000]');
  process.exit(2);
}
if (!/^0x[0-9a-fA-F]{40}$/.test(payee)) {
  console.error(`--payee must be a 20-byte address, got ${JSON.stringify(payee)}`);
  process.exit(2);
}

const held = JSON.parse(readFileSync(keyPath, 'utf8'));
const secretKey = Buffer.from(String(held.private_key_hex).replace(/^0x/, ''), 'hex');
if (secretKey.length !== 32) {
  console.error('the key file must carry a 32-byte private_key_hex');
  process.exit(2);
}
const address = '0x' + Buffer.from(keccak_256(secp256k1.getPublicKey(secretKey, false).subarray(1))).subarray(12).toString('hex');
if (typeof held.address === 'string' && held.address.toLowerCase() !== address) {
  console.error(`the key file names ${held.address} but the key derives ${address}: refusing to spend from an address you did not mean`);
  process.exit(2);
}

const rpc = async (method, params) => {
  const res = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
};

const chainId = Number(BigInt(await rpc('eth_chainId', [])));
if (chainId !== CHAIN_ID) {
  console.error(`the endpoint is chain ${chainId}, and this script settles on Base Sepolia (${CHAIN_ID}) only`);
  process.exit(2);
}

const uint256 = (value) => Buffer.from(BigInt(value).toString(16).padStart(64, '0'), 'hex');
const word = (value) => Buffer.from(value.slice(2).toLowerCase().padStart(64, '0'), 'hex');
const utf8 = (value) => Buffer.from(value, 'utf8');

// The domain, read from the token contract rather than assumed: name() and version() are what the
// contract's own EIP-712 domain uses, and a signature over anything else is refused on chain.
const decodeString = (ret) => {
  const bytes = Buffer.from(ret.slice(2), 'hex');
  const offset = Number(BigInt('0x' + bytes.subarray(0, 32).toString('hex')));
  const length = Number(BigInt('0x' + bytes.subarray(offset, offset + 32).toString('hex')));
  return bytes.subarray(offset + 32, offset + 32 + length).toString('utf8');
};
const name = decodeString(await rpc('eth_call', [{ to: USDC, data: '0x06fdde03' }, 'latest']));
const version = decodeString(await rpc('eth_call', [{ to: USDC, data: '0x54fd4d50' }, 'latest']));

const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
const AUTH_TYPE = 'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)';
const cat = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)));
const domainSeparator = keccak_256(cat(keccak_256(utf8(DOMAIN_TYPE)), keccak_256(utf8(name)), keccak_256(utf8(version)), uint256(CHAIN_ID), word(USDC)));

const now = Math.floor(Date.now() / 1000);
const authorization = {
  from: address,
  to: payee,
  value: String(amount),
  validAfter: String(now - 600),
  validBefore: String(now + 3600),
  nonce: '0x' + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('hex'),
};
const structHash = keccak_256(cat(
  keccak_256(utf8(AUTH_TYPE)),
  word(authorization.from),
  word(authorization.to),
  uint256(authorization.value),
  uint256(authorization.validAfter),
  uint256(authorization.validBefore),
  Buffer.from(authorization.nonce.slice(2), 'hex'),
));
const digest = keccak_256(cat(Buffer.from([0x19, 0x01]), domainSeparator, structHash));
// noble returns `recovery || r || s`; Ethereum wants `r || s || v` with v in {27,28}.
const signature = Buffer.from(secp256k1.sign(digest, secretKey, { format: 'recovered', prehash: false }));
const compact = Buffer.concat([signature.subarray(1, 65), Buffer.from([signature[0] + 27])]);
const signatureHex = '0x' + compact.toString('hex');

const requirements = {
  scheme: 'exact',
  network: `eip155:${CHAIN_ID}`,
  amount: String(amount),
  asset: USDC,
  payTo: payee,
  maxTimeoutSeconds: 60,
  extra: { assetTransferMethod: 'eip3009', name, version },
};
const paymentPayload = {
  x402Version: 2,
  resource: { url: 'https://example.invalid/seshat-rail-settlement', description: 'Seshat rail settlement', mimeType: 'application/json' },
  accepted: requirements,
  payload: { signature: signatureHex, authorization },
};

const post = async (path, body) => {
  const res = await fetch(`${FACILITATOR}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
};

const verified = await post('/verify', { x402Version: 2, paymentPayload, paymentRequirements: requirements });
if (verified.isValid !== true) {
  console.error(JSON.stringify({ stage: 'verify', ...verified }, null, 2));
  process.exit(1);
}
const settled = await post('/settle', { x402Version: 2, paymentPayload, paymentRequirements: requirements });
if (settled.success !== true) {
  console.error(JSON.stringify({ stage: 'settle', ...settled }, null, 2));
  process.exit(1);
}
console.log(JSON.stringify({ payer: address, payee, amount: String(amount), asset: USDC, network: `eip155:${CHAIN_ID}`, transaction: settled.transaction }, null, 2));
