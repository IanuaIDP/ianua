// Prints the code an authenticator app shows now for the `otpauth://`
// link in a file: six digits, a 30-second step, SHA-1, as the platform
// sets authenticators up.
//
//   node totp.mjs <file holding the link>

import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function seedOf(link) {
  const secret = new URL(link).searchParams.get("secret");
  if (!secret) {
    throw new Error("the link carries no secret");
  }
  let bits = "";
  for (const letter of secret.replace(/=+$/, "").toUpperCase()) {
    const value = ALPHABET.indexOf(letter);
    if (value < 0) {
      throw new Error("the secret is not base32");
    }
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map((byte) => parseInt(byte, 2)));
}

function codeAt(seed, seconds) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(seconds / 30)));
  const digest = createHmac("sha1", seed).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, "0");
}

const link = readFileSync(process.argv[2], "utf8").trim();
const now = Date.now() / 1000;
const left = 30 - Math.floor(now % 30);
console.log(`${codeAt(seedOf(link), now)}  (good for ${left} more seconds)`);
