// Pure key parsing/classification. No DOM, so it can be tested under node.

// Levels follow NSA advisory PP-26-4956 (Dec 2026), which flags EdDSA and every
// elliptic curve other than P-384/P-521 for ECDH/ECDSA by name, and points to
// CNSA 1.0 as the interim floor (RSA >= 3072).
export const LEVEL = {
  CURSED: "cursed", // named in the advisory
  CLOCK: "clock", // not flagged; CNSA 1.0-compatible
  WEAK: "weak", // below CNSA 1.0 minimums (DSA, RSA < 3072)
  UNKNOWN: "unknown",
};

export function b64decode(s) {
  const bin = atob(s.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bitLength(bytes) {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
}

function readSshStrings(blob) {
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const parts = [];
  let off = 0;
  while (off + 4 <= blob.length) {
    const len = view.getUint32(off);
    off += 4;
    if (off + len > blob.length) throw new Error("truncated ssh key");
    parts.push(blob.subarray(off, off + len));
    off += len;
  }
  return parts;
}

const SSH_EC = {
  "ssh-ed25519": { label: "Ed25519", bits: 256, level: LEVEL.CURSED },
  "sk-ssh-ed25519@openssh.com": { label: "Ed25519 (security key)", bits: 256, level: LEVEL.CURSED },
  "ecdsa-sha2-nistp256": { label: "ECDSA P-256", bits: 256, level: LEVEL.CURSED },
  "ecdsa-sha2-nistp384": { label: "ECDSA P-384", bits: 384, level: LEVEL.CLOCK },
  "ecdsa-sha2-nistp521": { label: "ECDSA P-521", bits: 521, level: LEVEL.CLOCK },
  "sk-ecdsa-sha2-nistp256@openssh.com": { label: "ECDSA P-256 (security key)", bits: 256, level: LEVEL.CURSED },
};

function rsaLevel(bits) {
  return bits < 3072 ? LEVEL.WEAK : LEVEL.CLOCK;
}

// line: "ssh-ed25519 AAAA..." as returned by the GitHub API (no comment).
export function classifySsh(line) {
  const [type, data] = line.trim().split(/\s+/);
  if (SSH_EC[type]) return { type, ...SSH_EC[type] };
  if (type === "ssh-rsa") {
    try {
      const [, , n] = readSshStrings(b64decode(data));
      const bits = bitLength(n);
      return { type, label: `RSA-${bits}`, bits, level: rsaLevel(bits) };
    } catch {
      return { type, label: "RSA", bits: null, level: LEVEL.CLOCK };
    }
  }
  if (type === "ssh-dss") return { type, label: "DSA", bits: 1024, level: LEVEL.WEAK };
  return { type, label: type, bits: null, level: LEVEL.UNKNOWN };
}

export async function sshFingerprint(line) {
  const data = line.trim().split(/\s+/)[1];
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", b64decode(data)));
  let bin = "";
  for (const b of digest) bin += String.fromCharCode(b);
  return "SHA256:" + btoa(bin).replace(/=+$/, "");
}

// --- OpenPGP (RFC 9580) ---

const PGP_ALGOS = {
  1: "RSA", 2: "RSA", 3: "RSA",
  16: "ElGamal", 17: "DSA",
  18: "ECDH", 19: "ECDSA", 22: "EdDSA",
  25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
};
const PGP_EC_ALGOS = new Set([18, 19, 22, 25, 26, 27, 28]);

const CURVE_OIDS = {
  "2b06010401da470f01": { name: "Ed25519", bits: 256 },
  "2b060104019755010501": { name: "Curve25519", bits: 256 },
  "2b8104000a": { name: "secp256k1", bits: 256 },
  "2a8648ce3d030107": { name: "P-256", bits: 256 },
  "2b81040022": { name: "P-384", bits: 384 },
  "2b81040023": { name: "P-521", bits: 521 },
  "2b2403030208010107": { name: "brainpoolP256r1", bits: 256 },
  "2b240303020801010b": { name: "brainpoolP384r1", bits: 384 },
  "2b240303020801010d": { name: "brainpoolP512r1", bits: 512 },
  "2b6570": { name: "Ed448", bits: 448 },
  "2b656f": { name: "X448", bits: 448 },
};
const FIXED_CURVE = { 25: ["X25519", 256], 26: ["X448", 448], 27: ["Ed25519", 256], 28: ["Ed448", 448] };

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

// Returns the body of the first packet in an OpenPGP binary blob.
function firstPacketBody(buf) {
  const h = buf[0];
  if (!(h & 0x80)) throw new Error("not an OpenPGP packet");
  let off = 1;
  let len;
  if (h & 0x40) {
    const o = buf[off++];
    if (o < 192) len = o;
    else if (o < 224) len = ((o - 192) << 8) + buf[off++] + 192;
    else if (o === 255) {
      len = ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
      off += 4;
    } else throw new Error("partial-length key packet");
  } else {
    const lt = h & 0x03;
    if (lt === 0) len = buf[off++];
    else if (lt === 1) { len = (buf[off] << 8) | buf[off + 1]; off += 2; }
    else if (lt === 2) {
      len = ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
      off += 4;
    } else len = buf.length - off;
  }
  return buf.subarray(off, off + len);
}

// publicKeyB64: the `public_key` field of a GitHub GPG key or subkey.
export function classifyPgp(publicKeyB64) {
  let body;
  try {
    body = firstPacketBody(b64decode(publicKeyB64));
  } catch {
    return { label: "unparseable", bits: null, level: LEVEL.UNKNOWN };
  }
  const version = body[0];
  // v4: ver(1) time(4) algo(1); v5/v6 insert a 4-byte key-material length after algo.
  const algo = body[5];
  const afterAlgo = version === 4 ? 6 : 10;
  const algoName = PGP_ALGOS[algo] ?? `algorithm ${algo}`;

  if (PGP_EC_ALGOS.has(algo)) {
    let curve = null;
    if (FIXED_CURVE[algo]) curve = { name: FIXED_CURVE[algo][0], bits: FIXED_CURVE[algo][1] };
    else {
      const oidLen = body[afterAlgo];
      curve = CURVE_OIDS[hex(body.subarray(afterAlgo + 1, afterAlgo + 1 + oidLen))] ?? null;
    }
    const label = curve ? `${algoName} ${curve.name}`.replace(/^(\w+) \1$/, "$1") : algoName;
    const nsaApproved = (algo === 18 || algo === 19) && (curve?.name === "P-384" || curve?.name === "P-521");
    return { label, bits: curve?.bits ?? null, level: nsaApproved ? LEVEL.CLOCK : LEVEL.CURSED };
  }
  if (algo === 1 || algo === 2 || algo === 3) {
    const mpiBits = (body[afterAlgo] << 8) | body[afterAlgo + 1];
    return { label: `RSA-${mpiBits}`, bits: mpiBits, level: rsaLevel(mpiBits) };
  }
  if (algo === 17) return { label: "DSA", bits: null, level: LEVEL.WEAK };
  if (algo === 16) return { label: "ElGamal", bits: null, level: LEVEL.CLOCK };
  return { label: algoName, bits: null, level: LEVEL.UNKNOWN };
}

export function verdict(items) {
  if (items.length === 0) return "empty";
  if (items.some((i) => i.level === LEVEL.CURSED)) return "cursed";
  if (items.some((i) => i.level === LEVEL.WEAK)) return "weak";
  return "clock";
}
