// Key derivation, following ecml-signer.
//
// * ECDSA secp256k1: BIP32 at the path as given (hardened or not).
// * Post-quantum schemes: SLIP-0010 in ed25519 mode with a per-scheme HMAC key
//   ("<scheme> seed" instead of "ed25519 seed"), every path component forced
//   hardened (SLIP-0010 ed25519 only defines hardened children). This is
//   exactly os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, ..., key)
//   on the device: ecml-signer src/crypto/mldsa_derive.c ("ML-DSA-44 seed",
//   "ML-DSA-65 seed"), ZKNOX-HW-FALCON src/zknox/keys/derive.c ("Falcon-512
//   seed", "Falcon-1024 seed"), ledger-shrincs src/zknox/derive.c ("SHRINCS
//   seed"). The HMAC keys of all schemes live in lib/schemes.js.
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { concat, sha256, u32 } from './bytes.js';

export const HARDENED = 0x80000000;
export const MAX_PATH_LEN = 10; // MAX_BIP32_PATH in ecml-signer

/** "m/44'/60'/0'/0/0" -> [44|H, 60|H, 0|H, 0, 0]. Accepts ' or h for hardened. */
export function parsePath(path) {
  if (typeof path !== 'string' || !/^m(\/\d+['h]?)*$/.test(path)) throw new Error(`bad derivation path: ${path}`);
  const parts = path === 'm' ? [] : path.slice(2).split('/');
  if (parts.length > MAX_PATH_LEN) throw new Error(`derivation path too long: ${path}`);
  return parts.map((seg) => {
    const hard = /['h]$/.test(seg);
    const n = Number(hard ? seg.slice(0, -1) : seg);
    if (!Number.isSafeInteger(n) || n >= HARDENED) throw new Error(`bad path segment: ${seg}`);
    return (hard ? n + HARDENED : n) >>> 0;
  });
}

/** APDU encoding used by ecml-signer: count(1) || u32 BE per component. */
export function packPath(path) {
  const comps = typeof path === 'string' ? parsePath(path) : path;
  if (comps.length > MAX_PATH_LEN) throw new Error('derivation path too long');
  return concat(Uint8Array.of(comps.length), ...comps.map(u32));
}

export function mnemonicToSeed(mnemonic, passphrase = '') {
  if (!validateMnemonic(mnemonic, wordlist)) throw new Error('invalid BIP39 mnemonic');
  return mnemonicToSeedSync(mnemonic, passphrase);
}

/** BIP32 secp256k1 node at `path` (the ECDSA half: the path is used as given). */
export function bip32Secp256k1(seed, path) {
  const node = HDKey.fromMasterSeed(seed).derive(path);
  return { privateKey: node.privateKey, publicKey: node.publicKey, chainCode: node.chainCode };
}

/**
 * SLIP-0010 ed25519-mode node with a custom master HMAC key. Every component
 * is forced hardened, as the device does. Returns { key (32), chainCode (32) }.
 */
export function slip10Ed25519(seed, path, hmacKey = 'ed25519 seed') {
  const comps = typeof path === 'string' ? parsePath(path) : path;
  if (comps.length > MAX_PATH_LEN) throw new Error('derivation path too long');
  let I = hmac(sha512, new TextEncoder().encode(hmacKey), seed);
  let key = I.slice(0, 32);
  let chainCode = I.slice(32);
  for (const c of comps) {
    I = hmac(sha512, chainCode, concat(Uint8Array.of(0), key, u32((c | HARDENED) >>> 0)));
    key = I.slice(0, 32);
    chainCode = I.slice(32);
  }
  return { key, chainCode };
}

/**
 * SHRINCS 48-byte seed from a SLIP-0010 node (ledger-shrincs derive.c):
 * SHA256("ZKNOX-SHRINCS" || 0 || k || c) || SHA256("ZKNOX-SHRINCS" || 1 || k || c)[0:16].
 */
export function shrincsSeedFromNode({ key, chainCode }) {
  const label = new TextEncoder().encode('ZKNOX-SHRINCS');
  const h0 = sha256(label, Uint8Array.of(0), key, chainCode);
  const h1 = sha256(label, Uint8Array.of(1), key, chainCode);
  return concat(h0, h1.subarray(0, 16));
}
