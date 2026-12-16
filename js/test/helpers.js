import { readFileSync } from 'node:fs';
import { mnemonicToSeed } from '../lib/derive.js';

// The seed the ZKNOX Speculos tests run with (speculos --seed "yellow ... yellow").
export const SPECULOS_MNEMONIC = Array(12).fill('yellow').join(' ');
export const SEED = mnemonicToSeed(SPECULOS_MNEMONIC);
// ecml-signer's default path (all hardened) and an Ethereum-style path (mixed).
export const PATH = "m/44'/1'/0'/0'/0'";
export const ETH_PATH = "m/44'/60'/0'/0/0";
// HYBRIDSIGNER_FAST=1 trims the long loops (HSS exhaustion, SHRINCS stateless).
export const FAST = process.env.HYBRIDSIGNER_FAST === '1';

export const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));
