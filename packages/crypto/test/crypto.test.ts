import assert from "node:assert/strict";
import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import {
  canonicalJson,
  computeFingerprint,
  decryptAndVerifyBlobPayload,
  derivePeerId,
  encryptBlobPayload,
  extractIdentitySecretBuffers,
  formatFingerprint,
  generateIdentity,
  loadIdentityFile,
  normalizeFingerprint,
  packSignedBlobFrame,
  saveIdentityFile,
  signHttpRequest,
  signWsChallenge,
  unpackAndVerifyBlobFrame,
  verifyHttpRequestSignature,
  verifyKeyBinding,
  verifyWsChallengeSignature,
  type BlobAad,
} from "../src/index.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tb-crypto-test-"));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("canonicalJson (RFC 8785)", () => {
  it("sorts nested object keys lexicographically by UTF-16 code units", () => {
    const input = {
      z: 1,
      a: {
        d: true,
        b: null,
        c: [3, 1, 2],
      },
      m: "hello",
    };
    assert.equal(canonicalJson(input), '{"a":{"b":null,"c":[3,1,2],"d":true},"m":"hello","z":1}');
  });

  it("orders surrogate pairs before higher BMP code units per UTF-16 code unit ordering", () => {
    const input = {
      "\uf900": "bmp-f900",
      "\ud83d\ude00": "emoji-d83d",
      "\u20ac": "euro-20ac",
      a: "ascii-a",
      A: "ascii-A",
      "1": "digit-1",
      "\r": "cr",
    };
    assert.equal(
      canonicalJson(input),
      `{"\\r":"cr","1":"digit-1","A":"ascii-A","a":"ascii-a","\u20ac":"euro-20ac","\ud83d\ude00":"emoji-d83d","\uf900":"bmp-f900"}`,
    );
  });

  it("serializes -0 as 0 and uses ES finite number formatting", () => {
    assert.equal(canonicalJson(-0), "0");
    assert.equal(canonicalJson(0), "0");
    assert.equal(canonicalJson({ negZero: -0, sci: 1e21, small: 1e-7, dec: 1234.5 }), '{"dec":1234.5,"negZero":0,"sci":1e+21,"small":1e-7}');
    assert.equal(canonicalJson(Number.MIN_VALUE), "5e-324");
  });

  it("omits undefined object properties while preserving array order with null for undefined", () => {
    const obj = {
      b: undefined,
      a: 1,
      c: [1, undefined, "x", undefined],
      d: { keep: false, drop: undefined },
    };
    assert.equal(canonicalJson(obj), '{"a":1,"c":[1,null,"x",null],"d":{"keep":false}}');
  });

  it("escapes control characters and preserves slash without escaping", () => {
    assert.equal(canonicalJson({ url: "https://example.com/a/b", ctrl: "\x00\b\t\n\f\r\x1f" }), '{"ctrl":"\\u0000\\b\\t\\n\\f\\r\\u001f","url":"https://example.com/a/b"}');
  });

  it("supports shared non-circular references and Date toJSON", () => {
    const shared = { y: 2, x: 1 };
    const d = new Date("2026-01-02T03:04:05.000Z");
    assert.equal(
      canonicalJson({ b: shared, a: shared, ts: d }),
      '{"a":{"x":1,"y":2},"b":{"x":1,"y":2},"ts":"2026-01-02T03:04:05.000Z"}',
    );
  });

  it("rejects NaN, Infinity, -Infinity, bigint, functions, symbols, root undefined, and cycles", () => {
    assert.throws(() => canonicalJson(Number.NaN), TypeError);
    assert.throws(() => canonicalJson(Number.POSITIVE_INFINITY), TypeError);
    assert.throws(() => canonicalJson(Number.NEGATIVE_INFINITY), TypeError);
    assert.throws(() => canonicalJson({ bad: Number.NaN }), TypeError);
    assert.throws(() => canonicalJson([Number.POSITIVE_INFINITY]), TypeError);
    assert.throws(() => canonicalJson(10n), TypeError);
    assert.throws(() => canonicalJson({ big: 10n }), TypeError);
    assert.throws(() => canonicalJson(() => 1), TypeError);
    assert.throws(() => canonicalJson({ fn: () => 1 }), TypeError);
    assert.throws(() => canonicalJson([() => 1]), TypeError);
    assert.throws(() => canonicalJson(Symbol("s")), TypeError);
    assert.throws(() => canonicalJson({ sym: Symbol("s") }), TypeError);
    assert.throws(() => canonicalJson(undefined), TypeError);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    assert.throws(() => canonicalJson(cyclic), TypeError);
  });
});

describe("identity, key binding, fingerprints, and secure persistence", () => {
  it("generates valid Ed25519 + X25519 identity with deterministic peerId and 128-bit fingerprint", () => {
    const alice = generateIdentity("alice");
    assert.equal(alice.handle, "alice");
    assert.match(alice.peerId, /^[0-9a-f]{32}$/);
    assert.match(alice.fingerprint, /^[0-9a-f]{32}$/);

    const signPubDer = Buffer.from(alice.signPub, "base64url");
    const encPubDer = Buffer.from(alice.encPub, "base64url");
    const expectedPeerId = createHash("sha256").update(signPubDer).digest().subarray(0, 16).toString("hex");
    const expectedFp = createHash("sha256")
      .update(Buffer.from("tb-fp-v1:", "utf8"))
      .update(signPubDer)
      .update(encPubDer)
      .digest()
      .subarray(0, 16)
      .toString("hex");

    assert.equal(alice.peerId, expectedPeerId);
    assert.equal(alice.fingerprint, expectedFp);
    assert.equal(derivePeerId(alice.signPub), expectedPeerId);
    assert.equal(computeFingerprint(alice.signPub, alice.encPub), expectedFp);

    const verified = verifyKeyBinding(alice);
    assert.deepEqual(verified, { valid: true, fingerprint: alice.fingerprint });
  });

  it("formats and normalizes 128-bit fingerprints", () => {
    const raw = "A4F291C088BE19D43F01223344556677";
    const formatted = formatFingerprint(raw);
    assert.equal(formatted, "a4f2:91c0:88be:19d4:3f01:2233:4455:6677");
    assert.equal(normalizeFingerprint("A4F2:91C0 88BE:19D4:3F01:2233:4455:6677"), raw.toLowerCase());

    assert.throws(() => normalizeFingerprint("abcd"));
    assert.throws(() => normalizeFingerprint("a4f2-91c0-88be-19d4-3f01-2233-4455-6677"));
    assert.throws(() => normalizeFingerprint("zzzz91c088be19d43f01223344556677"));
  });

  it("detects tampered peerId, signPub, encPub, or keyBindSig in verifyKeyBinding", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");

    assert.equal(verifyKeyBinding({ ...alice, peerId: bob.peerId }).valid, false);
    assert.equal(verifyKeyBinding({ ...alice, encPub: bob.encPub }).valid, false);
    assert.equal(verifyKeyBinding({ ...alice, signPub: bob.signPub }).valid, false);
    assert.equal(verifyKeyBinding({ ...alice, keyBindSig: bob.keyBindSig }).valid, false);

    // Swap encryption key into signPub (X25519 key confusion attempt).
    assert.equal(verifyKeyBinding({ ...alice, signPub: alice.encPub }).valid, false);
    assert.equal(verifyKeyBinding({ ...alice, encPub: alice.signPub }).valid, false);
    assert.equal(verifyKeyBinding({ ...alice, keyBindSig: "not!valid" }).valid, false);
  });

  it("atomically saves with 0700 dir / 0600 file and validates permissions and integrity on load", () => {
    withTempDir((dir) => {
      const alice = generateIdentity("alice");
      const subDir = path.join(dir, "nested", "config");
      const idPath = path.join(subDir, "identity.json");

      saveIdentityFile(idPath, alice);

      const dirStat = fs.statSync(subDir);
      const fileStat = fs.statSync(idPath);
      assert.equal(dirStat.mode & 0o777, 0o700);
      assert.equal(fileStat.mode & 0o777, 0o600);
      assert.deepEqual(fs.readdirSync(subDir), ["identity.json"]);

      const loaded = loadIdentityFile(idPath);
      assert.deepEqual(loaded, alice);

      // Insecure permissions (0644) must fail to load.
      fs.chmodSync(idPath, 0o644);
      assert.throws(() => loadIdentityFile(idPath), /Insecure permissions/);
      fs.chmodSync(idPath, 0o600);

      // Symlink must be rejected.
      const linkPath = path.join(subDir, "identity-link.json");
      fs.symlinkSync(idPath, linkPath);
      assert.throws(() => loadIdentityFile(linkPath), /symlink/);

      // Tampered private key mismatch must be rejected on load.
      const bob = generateIdentity("bob");
      const tampered = { ...alice, encPriv: bob.encPriv };
      fs.writeFileSync(idPath, JSON.stringify(tampered), { mode: 0o600 });
      assert.throws(() => loadIdentityFile(idPath), /encPriv does not match encPub/);
    });
  });

  it("extracts distinct secret buffers for Layer 6 output scanning without mutating identity", () => {
    const alice = generateIdentity("alice");
    const bufs = extractIdentitySecretBuffers(alice);
    assert.ok(bufs.length >= 4);

    const containsString = (needle: string): boolean =>
      bufs.some((b) => b.equals(Buffer.from(needle, "utf8")));
    const containsBytes = (needle: Buffer): boolean =>
      bufs.some((b) => b.equals(needle));

    assert.equal(containsString(alice.signPriv), true);
    assert.equal(containsString(alice.encPriv), true);
    assert.equal(containsBytes(Buffer.from(alice.signPriv, "base64url")), true);
    assert.equal(containsBytes(Buffer.from(alice.encPriv, "base64url")), true);

    for (const b of bufs) {
      b.fill(0);
    }
    // Original identity strings remain untouched.
    assert.equal(verifyKeyBinding(alice).valid, true);
  });
});

describe("HTTP and WebSocket Ed25519 request envelopes", () => {
  it("signs and verifies HTTP requests and rejects any tampered component", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");
    const body = Buffer.from(JSON.stringify({ mode: "read-only" }), "utf8");

    const baseParams = {
      method: "post",
      pathWithQuery: "/v1/tasks/lease?wait=30",
      origin: "https://tb.example.com",
      timestampMs: 1735689600123,
      nonce: "0123456789abcdef0123456789abcdef",
      body,
      signPriv: alice.signPriv,
    };

    const sig = signHttpRequest(baseParams);
    assert.equal(
      verifyHttpRequestSignature({
        method: "POST",
        pathWithQuery: baseParams.pathWithQuery,
        origin: baseParams.origin,
        timestampMs: baseParams.timestampMs,
        nonce: baseParams.nonce,
        body: body.toString("utf8"),
        signature: sig,
        signPub: alice.signPub,
      }),
      true,
    );

    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        method: "GET",
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        pathWithQuery: "/v1/tasks/lease?wait=31",
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        pathWithQuery: "/v1/tasks/other?wait=30",
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        origin: "https://evil.example.com",
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        timestampMs: baseParams.timestampMs + 1,
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        nonce: "ffffffffffffffffffffffffffffffff",
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        body: Buffer.from(JSON.stringify({ mode: "workspace-write" }), "utf8"),
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        signature: sig,
        signPub: bob.signPub,
      }),
      false,
    );
    assert.equal(
      verifyHttpRequestSignature({
        ...baseParams,
        signature: `${sig.slice(0, -1)}${sig.endsWith("A") ? "B" : "A"}`,
        signPub: alice.signPub,
      }),
      false,
    );
  });

  it("signs and verifies WebSocket challenge payloads and rejects tampered values", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");
    const challengeHex = randomBytes(32).toString("hex");

    const sig = signWsChallenge({
      peerId: alice.peerId,
      challengeHex,
      signPriv: alice.signPriv,
    });

    assert.equal(
      verifyWsChallengeSignature({
        peerId: alice.peerId,
        challengeHex,
        signature: sig,
        signPub: alice.signPub,
      }),
      true,
    );

    assert.equal(
      verifyWsChallengeSignature({
        peerId: bob.peerId,
        challengeHex,
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyWsChallengeSignature({
        peerId: alice.peerId,
        challengeHex: `${challengeHex.slice(0, -2)}00`,
        signature: sig,
        signPub: alice.signPub,
      }),
      false,
    );
    assert.equal(
      verifyWsChallengeSignature({
        peerId: alice.peerId,
        challengeHex,
        signature: sig,
        signPub: bob.signPub,
      }),
      false,
    );
  });
});

describe("E2EE signed blob encryption and verification", () => {
  it("round-trips request and result payloads across modes and empty plaintext", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");

    const reqPlaintext = Buffer.from("Review auth middleware for lease races", "utf8");
    const reqFrame = encryptBlobPayload({
      plaintext: reqPlaintext,
      taskId: "t_9c1a",
      turnIndex: 1,
      leaseEpoch: 4,
      direction: "request",
      mode: "read-only",
      sender: alice,
      recipient: { peerId: bob.peerId, encPub: bob.encPub },
    });

    const unpackedReq = decryptAndVerifyBlobPayload({
      frame: reqFrame,
      expectedTaskId: "t_9c1a",
      expectedTurnIndex: 1,
      expectedLeaseEpoch: 4,
      expectedDirection: "request",
      expectedMode: "read-only",
      expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
      recipient: bob,
    });
    assert.deepEqual(unpackedReq.plaintext, reqPlaintext);
    assert.equal(unpackedReq.aad.v, 1);
    assert.equal(unpackedReq.aad.mode, "read-only");
    assert.equal(unpackedReq.aad.sender_peer_id, alice.peerId);
    assert.equal(unpackedReq.aad.recipient_peer_id, bob.peerId);

    // Result turn in workspace-write mode with empty plaintext.
    const emptyPlaintext = Buffer.alloc(0);
    const resFrame = encryptBlobPayload({
      plaintext: emptyPlaintext,
      taskId: "t_9c1a",
      turnIndex: 2,
      leaseEpoch: 5,
      direction: "result",
      mode: "workspace-write",
      sender: bob,
      recipient: { peerId: alice.peerId, encPub: alice.encPub },
    });

    const unpackedRes = decryptAndVerifyBlobPayload({
      frame: resFrame,
      expectedTaskId: "t_9c1a",
      expectedTurnIndex: 2,
      expectedLeaseEpoch: 5,
      expectedDirection: "result",
      expectedSender: { peerId: bob.peerId, signPub: bob.signPub },
      recipient: alice,
    });
    assert.equal(unpackedRes.plaintext.length, 0);
    assert.equal(unpackedRes.aad.mode, "workspace-write");
    assert.equal(unpackedRes.aad.direction, "result");
  });

  it("rejects tampered AAD, IV, ciphertext, authTag, and signature", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");

    const frame = encryptBlobPayload({
      plaintext: Buffer.from("secret payload", "utf8"),
      taskId: "t_tamper",
      turnIndex: 1,
      leaseEpoch: 1,
      direction: "request",
      mode: "read-only",
      sender: alice,
      recipient: { peerId: bob.peerId, encPub: bob.encPub },
    });

    // Compute exact offsets inside tb-blob-v1 frame to mutate each section deterministically.
    const magicLen = 11;
    const aadLenOffset = magicLen;
    const aadLen = frame.readUInt32BE(aadLenOffset);
    const ivLenOffset = aadLenOffset + 4 + aadLen;
    const ivLen = frame.readUInt32BE(ivLenOffset);
    const ctLenOffset = ivLenOffset + 4 + ivLen;
    const ctLen = frame.readUInt32BE(ctLenOffset);
    const tagLenOffset = ctLenOffset + 4 + ctLen;
    const tagLen = frame.readUInt32BE(tagLenOffset);
    const sigLenOffset = tagLenOffset + 4 + tagLen;

    const mutateAt = (index: number): Buffer => {
      const copy = Buffer.from(frame);
      copy[index] = (copy[index] ?? 0) ^ 0xff;
      return copy;
    };

    const verifyFails = (badFrame: Buffer): void => {
      assert.throws(() =>
        decryptAndVerifyBlobPayload({
          frame: badFrame,
          expectedTaskId: "t_tamper",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 1,
          expectedDirection: "request",
          expectedMode: "read-only",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bob,
        }),
      );
    };

    verifyFails(mutateAt(aadLenOffset + 4 + 2)); // AAD tampered
    verifyFails(mutateAt(ivLenOffset + 4)); // IV tampered
    verifyFails(mutateAt(ctLenOffset + 4)); // Ciphertext tampered
    verifyFails(mutateAt(tagLenOffset + 4)); // Auth tag tampered
    verifyFails(mutateAt(sigLenOffset + 4)); // Signature tampered
  });

  it("verifies Ed25519 signature and AAD invariants BEFORE attempting decryption", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");
    const carol = generateIdentity("carol");

    const frame = encryptBlobPayload({
      plaintext: Buffer.from("confidential code", "utf8"),
      taskId: "t_fence",
      turnIndex: 1,
      leaseEpoch: 10,
      direction: "request",
      mode: "workspace-write",
      sender: alice,
      recipient: { peerId: bob.peerId, encPub: bob.encPub },
    });

    // Give bob a wrong encPriv so decryption would throw AEAD/ECDH error if ever reached.
    const bobWithWrongEncPriv = { ...bob, encPriv: carol.encPriv };

    // Tampered signature must fail specifically at Ed25519 signature check first.
    const badSigFrame = Buffer.from(frame);
    badSigFrame[badSigFrame.length - 1] = (badSigFrame[badSigFrame.length - 1] ?? 0) ^ 0x01;
    assert.throws(
      () =>
        decryptAndVerifyBlobPayload({
          frame: badSigFrame,
          expectedTaskId: "t_fence",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 10,
          expectedDirection: "request",
          expectedMode: "workspace-write",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bobWithWrongEncPriv,
        }),
      /signature verification failed/,
    );

    // Stale lease_epoch must fail at AAD check before decryption is attempted.
    assert.throws(
      () =>
        decryptAndVerifyBlobPayload({
          frame,
          expectedTaskId: "t_fence",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 11,
          expectedDirection: "request",
          expectedMode: "workspace-write",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bobWithWrongEncPriv,
        }),
      /lease_epoch mismatch/,
    );

    // Mode mismatch must fail at AAD check before decryption is attempted.
    assert.throws(
      () =>
        decryptAndVerifyBlobPayload({
          frame,
          expectedTaskId: "t_fence",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 10,
          expectedDirection: "request",
          expectedMode: "read-only",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bobWithWrongEncPriv,
        }),
      /mode mismatch/,
    );
  });

  it("rejects wrong recipient, wrong sender, wrong taskId, wrong turnIndex, and wrong direction", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");
    const carol = generateIdentity("carol");

    const frame = encryptBlobPayload({
      plaintext: Buffer.from("hello", "utf8"),
      taskId: "t_1",
      turnIndex: 2,
      leaseEpoch: 3,
      direction: "request",
      mode: "read-only",
      sender: alice,
      recipient: { peerId: bob.peerId, encPub: bob.encPub },
    });

    assert.throws(() =>
      decryptAndVerifyBlobPayload({
        frame,
        expectedTaskId: "t_1",
        expectedTurnIndex: 2,
        expectedLeaseEpoch: 3,
        expectedDirection: "request",
        expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
        recipient: carol,
      }),
    );

    assert.throws(() =>
      decryptAndVerifyBlobPayload({
        frame,
        expectedTaskId: "t_1",
        expectedTurnIndex: 2,
        expectedLeaseEpoch: 3,
        expectedDirection: "request",
        expectedSender: { peerId: carol.peerId, signPub: carol.signPub },
        recipient: bob,
      }),
    );

    assert.throws(() =>
      decryptAndVerifyBlobPayload({
        frame,
        expectedTaskId: "t_other",
        expectedTurnIndex: 2,
        expectedLeaseEpoch: 3,
        expectedDirection: "request",
        expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
        recipient: bob,
      }),
    );

    assert.throws(() =>
      decryptAndVerifyBlobPayload({
        frame,
        expectedTaskId: "t_1",
        expectedTurnIndex: 3,
        expectedLeaseEpoch: 3,
        expectedDirection: "request",
        expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
        recipient: bob,
      }),
    );

    assert.throws(() =>
      decryptAndVerifyBlobPayload({
        frame,
        expectedTaskId: "t_1",
        expectedTurnIndex: 2,
        expectedLeaseEpoch: 3,
        expectedDirection: "result",
        expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
        recipient: bob,
      }),
    );
  });

  it("rejects malformed, truncated, trailing-bytes, and re-signed non-canonical/invalid AAD frames", () => {
    const alice = generateIdentity("alice");
    const bob = generateIdentity("bob");

    const validFrame = encryptBlobPayload({
      plaintext: Buffer.from("data", "utf8"),
      taskId: "t_mal",
      turnIndex: 1,
      leaseEpoch: 1,
      direction: "request",
      mode: "read-only",
      sender: alice,
      recipient: { peerId: bob.peerId, encPub: bob.encPub },
    });

    // Truncated at various offsets.
    assert.throws(() => unpackAndVerifyBlobFrame(Buffer.alloc(0), alice.signPub));
    assert.throws(() => unpackAndVerifyBlobFrame(validFrame.subarray(0, 10), alice.signPub));
    assert.throws(() => unpackAndVerifyBlobFrame(validFrame.subarray(0, validFrame.length - 1), alice.signPub));

    // Wrong magic header.
    const badMagic = Buffer.from(validFrame);
    badMagic.write("tb-blob-v2\0", 0, "utf8");
    assert.throws(() => unpackAndVerifyBlobFrame(badMagic, alice.signPub), /magic/);

    // Trailing bytes appended after valid frame.
    const withTrailing = Buffer.concat([validFrame, Buffer.from([0x00])]);
    assert.throws(() => unpackAndVerifyBlobFrame(withTrailing, alice.signPub), /trailing bytes/);

    // Re-signed frame with non-canonical AAD JSON key order must be rejected before decryption.
    const unpacked = unpackAndVerifyBlobFrame(validFrame, alice.signPub);
    const parsedAad = JSON.parse(unpacked.aadBytes.toString("utf8")) as BlobAad;
    const nonCanonicalAad = Buffer.from(
      JSON.stringify({
        v: parsedAad.v,
        task_id: parsedAad.task_id,
        turn_index: parsedAad.turn_index,
        lease_epoch: parsedAad.lease_epoch,
        direction: parsedAad.direction,
        sender_peer_id: parsedAad.sender_peer_id,
        recipient_peer_id: parsedAad.recipient_peer_id,
        mode: parsedAad.mode,
        eph_pub: parsedAad.eph_pub,
      }),
      "utf8",
    );
    const reSignedNonCanonical = packSignedBlobFrame(
      {
        aadBytes: nonCanonicalAad,
        iv: unpacked.iv,
        ciphertext: unpacked.ciphertext,
        authTag: unpacked.authTag,
      },
      alice.signPriv,
    );
    assert.throws(
      () =>
        decryptAndVerifyBlobPayload({
          frame: reSignedNonCanonical,
          expectedTaskId: "t_mal",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 1,
          expectedDirection: "request",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bob,
        }),
      /canonical/,
    );

    // Re-signed frame with wrong IV length must be rejected before decryption.
    const reSignedBadIv = packSignedBlobFrame(
      {
        aadBytes: unpacked.aadBytes,
        iv: Buffer.alloc(8, 1),
        ciphertext: unpacked.ciphertext,
        authTag: unpacked.authTag,
      },
      alice.signPriv,
    );
    assert.throws(
      () =>
        decryptAndVerifyBlobPayload({
          frame: reSignedBadIv,
          expectedTaskId: "t_mal",
          expectedTurnIndex: 1,
          expectedLeaseEpoch: 1,
          expectedDirection: "request",
          expectedSender: { peerId: alice.peerId, signPub: alice.signPub },
          recipient: bob,
        }),
      /Invalid AES-GCM IV length/,
    );

    // Re-signed frame where an attacker claims an invalid signature prefix directly.
    const fakeFrame = Buffer.from(validFrame);
    const signPrivKey = createPrivateKey({
      key: Buffer.from(alice.signPriv, "base64url"),
      format: "der",
      type: "pkcs8",
    });
    const fakeRawSig = sign(null, Buffer.from("wrong-domain", "utf8"), signPrivKey);
    fakeRawSig.copy(fakeFrame, fakeFrame.length - 64);
    assert.throws(() => unpackAndVerifyBlobFrame(fakeFrame, alice.signPub), /signature verification failed/);
  });
});
