import { test } from "node:test";
import assert from "node:assert/strict";
import { classifySsh, classifyPgp, sshFingerprint, verdict, LEVEL } from "../public/keys.js";

const ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGQtEd/tGQ6jLPVVu68FgzjPOEru0VH2J3QdOG1cU3fv";
const ECDSA = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHKiNJDNPZyaKyUziLcXhvyupZ0/LE3TVJ/vjimXNTyIx1+htkoNyGqht4B2oCaE8Xdy4vzMg4V2KGU5052uX6A=";
const RSA3072 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFzyTKlNjHFTkHJS6Fp/JMWAcHZ+lnjeckk/ENOzBEHN+0j/iLXifl2o1PWl9iBZM6nT760k0+2y31fhBNUXPkAIIURVvK0eW/5jEdARPOarHoGm1uEX6AeGfDnJi7JRHyInzilH2aZs5Iv1u/wnHxv1zbgtRU345QS6tEu8UlKnFN721g51T4sPxAdwNFFEXkf9tXMlYku3eogwPt+wkR0G1/kUOZkB4LhmBT46WGa07EWBt3aFdMWhCvYh0YN6tBcn7D58EJWsbt94lzclwxxVik14aI6GfUQ7mlx4VUZiRymMXqCnq5m6CzDCKvcVAzOmXTgM3Zaufl8wpY17Ht+I18emEjZ8N3XXPH95ZLXUMioz0UBBzEtE1QiQGihc0nmRcoZw6lwgwZ53ZbOFr616m09n+Ykr0nXVtz9YyZH1TUCCxSPgs/J89f8MQ9UHS+LFPvFDyiR1N+8bp8U6K33yvQfBP1IRMfwrlg4BeF61PCnKDS0yOYVfAFhEHszqU=";
// GitHub's web-flow commit signing key (RSA-2048), from api.github.com/users/web-flow/gpg_keys
const WEBFLOW_PGP = "xsBNBFmUaEEBCACzXTDt6ZnyaVtueZASBzgnAmK13q9Urgch+sKYeIhdymjuMQtax15OklctmrZtqre5kwPUosG3/B2/ikuPYElcHgGPL4uL5Em6S5C/oozfkYzhwRrTSQzvYjsE4I34To4UdE9KA97wrQjGoz2Bx72WDLyWwctD3DKQtYeHXswXXtXwKfjQ7Fy4+Bf5IPh76dA8NJ6UtjjLIDlKqdxLW4atHe6xWFaJ+XdLUtsAroZcXBeWDCPabuXCDscJcLJRKZVc62gOZXXtPfoHqvUPp3nuLA4YjH9bphbrMWMf810Wxz9JTd3vyWgGqNY0zbBqeZoGv+TuExlRHT8ASGFS9SVDABEBAAE=";

function pgpPacket(tag, bodyBytes) {
  return Buffer.from([0xc0 | tag, bodyBytes.length, ...bodyBytes]).toString("base64");
}
const point = new Array(33).fill(0x40);
const oid = (h) => [h.length / 2, ...Buffer.from(h, "hex")];

test("ssh ed25519 and ecdsa are cursed", () => {
  assert.deepEqual(
    [classifySsh(ED25519).label, classifySsh(ED25519).level],
    ["Ed25519", LEVEL.CURSED],
  );
  assert.equal(classifySsh(ECDSA).label, "ECDSA P-256");
  assert.equal(classifySsh(ECDSA).level, LEVEL.CURSED);
});

test("ssh P-384/P-521 are not on the NSA list", () => {
  assert.equal(classifySsh("ecdsa-sha2-nistp384 AAAA").level, LEVEL.CLOCK);
  assert.equal(classifySsh("ecdsa-sha2-nistp521 AAAA").level, LEVEL.CLOCK);
});

test("pgp ECDSA P-384 is not on the NSA list, brainpoolP384 is", () => {
  const p384 = [4, 1, 2, 3, 4, 19, ...oid("2b81040022"), ...point];
  assert.deepEqual(classifyPgp(pgpPacket(6, p384)), { label: "ECDSA P-384", bits: 384, level: LEVEL.CLOCK });
  const bp384 = [4, 1, 2, 3, 4, 19, ...oid("2b240303020801010b"), ...point];
  assert.equal(classifyPgp(pgpPacket(6, bp384)).level, LEVEL.CURSED);
});

test("ssh rsa reports modulus size", () => {
  const r = classifySsh(RSA3072);
  assert.equal(r.bits, 3072);
  assert.equal(r.level, LEVEL.CLOCK);
});

test("ssh fingerprint matches ssh-keygen", async () => {
  assert.equal(await sshFingerprint(ED25519), "SHA256:ySqRt9Xf7gcxf3i+JXfNUnnbKU1d29VykouBLSDuniU");
});

test("pgp rsa-2048 from real GitHub key is below the CNSA 1.0 minimum", () => {
  assert.deepEqual(classifyPgp(WEBFLOW_PGP), { label: "RSA-2048", bits: 2048, level: LEVEL.WEAK });
});

test("pgp legacy EdDSA Ed25519 primary key", () => {
  const body = [4, 1, 2, 3, 4, 22, ...oid("2b06010401da470f01"), ...point];
  const r = classifyPgp(pgpPacket(6, body));
  assert.equal(r.label, "EdDSA Ed25519");
  assert.equal(r.level, LEVEL.CURSED);
});

test("pgp ECDH Curve25519 subkey", () => {
  const body = [4, 1, 2, 3, 4, 18, ...oid("2b060104019755010501"), ...point];
  assert.equal(classifyPgp(pgpPacket(14, body)).label, "ECDH Curve25519");
});

test("pgp v6 native Ed25519", () => {
  const body = [6, 1, 2, 3, 4, 27, 0, 0, 0, 32, ...new Array(32).fill(1)];
  assert.equal(classifyPgp(pgpPacket(6, body)).label, "Ed25519");
});

test("verdict", () => {
  assert.equal(verdict([]), "empty");
  assert.equal(verdict([{ level: LEVEL.CLOCK }, { level: LEVEL.CURSED }]), "cursed");
  assert.equal(verdict([{ level: LEVEL.CLOCK }]), "clock");
});
