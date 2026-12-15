# 2Link Threat Model v0.3

Scope: V1, two PCs on the same LAN over direct TCP, as defined in
[protocol-spec.md](protocol-spec.md). Section references like "spec §4.5" point
there.

## 1. System overview

```
 PC1                                                   PC2
+-----------------------+                     +-----------------------+
| CLI / UI              |                     | CLI / UI              |
| session, transfer,    |   primary (TCP)     | session, transfer,    |
| storage               |<===================>| storage               |
| keystore, trust store |   bulk (TCP)        | keystore, trust store |
| file system           |<===================>| file system           |
+-----------------------+   discovery (UDP)   +-----------------------+
            ^ ^ ^ ^ ^ ^   <- - - - - - - - ->   ^ ^ ^ ^ ^ ^
                      shared LAN: other hosts, attacker
```

## 2. Assets

| ID | Asset | Property to protect |
|----|-------|---------------------|
| A1 | Static private key | Confidentiality; never leaves the device |
| A2 | Trust store (pinned peer keys) | Integrity |
| A3 | Session keys | Confidentiality; erased when the session ends |
| A4 | Message contents | Confidentiality, integrity, authenticity |
| A5 | File contents and transfer metadata (names, sizes, hashes) | Confidentiality, integrity, authenticity |
| A6 | Local file system outside the download directory | Integrity (no writes outside it) |
| A7 | Message log and transfer state on disk | Integrity; tamper evidence |
| A8 | Availability of the app and host (CPU, memory, disk) | Availability |
| A9 | Device metadata (name, device ID, online status) | Limited: treated as public on the LAN |

## 3. Threat actors

| ID | Actor | Capabilities |
|----|-------|--------------|
| T1 | Passive LAN attacker | Reads all LAN traffic, including broadcasts |
| T2 | Active LAN attacker | T1 plus injecting, dropping, modifying, replaying and reordering packets; ARP spoofing; opening TCP connections; sending forged discovery announcements |
| T3 | Man-in-the-middle during pairing | T2, positioned between both PCs during first pairing |
| T4 | Malicious unpaired device | Runs a modified 2Link client; tries to pair, connect or crash peers |
| T5 | Malicious or compromised paired device | Holds valid keys; sends well-authenticated but hostile frames, files and messages |
| T6 | Resource-exhaustion attacker | T2 or T4 aiming to exhaust memory, CPU, disk, sockets or pairing attempts |
| T7 | Local unprivileged user or process on the same PC | Reads world-readable files; cannot read other users' keystore entries |

## 4. Trust boundaries

| ID | Boundary | Crosses it |
|----|----------|------------|
| B1 | Network → process | Every TCP byte and UDP datagram. All input is hostile until parsed, bounds-checked and (after the handshake) authenticated. |
| B2 | Unauthenticated → authenticated | The Noise handshake. Before it completes, nothing a peer says is trusted. |
| B3 | Authenticated → trusted | User SAS confirmation (XX) or a pinned key (IK). An authenticated but unpaired key is not trusted. |
| B4 | Trusted peer → local resources | Peer-supplied file names, sizes, chunk counts, message sizes. A trusted peer can still be malicious (T5). |
| B5 | Process → disk / keystore | Private key, trust store, message log, partial files. |

## 5. Assumptions

- The operating system, the key storage (DPAPI on Windows, file permissions on
  Linux) and the user account running 2Link are not compromised.
- libsodium, noise-c (pinned at `cfe2541`) and BLAKE3 are correctly implemented.
  2Link's own `Rekey()` shim is not covered by this assumption; it is our code and
  is verified by X2.
- Users actually compare the SAS on both screens before confirming.
- The CSPRNG (libsodium `randombytes`) is sound.
- First pairing happens with both users physically able to see both screens, or
  using a trusted channel to compare codes.

## 6. Threats and mitigations

Each threat lists the actor, the mitigation, and how it will be verified. The
"Verified by" column becomes concrete test cases in the testing strategy (task 0.6).
Status is `spec` (designed, not implemented) for all of v0.1.

### 6.1 Discovery

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| D1 | Forged announcement impersonates a known peer | T2, T4 | Discovery never grants trust (spec §8). A paired device is trusted only after IK against the pinned key succeeds. | Integration test: forged announcement with a trusted name and a foreign key is shown as unverified; IK against it fails |
| D2 | Announcement with mismatched `DEVICE_ID` and key | T2 | Receiver drops it unless `DEVICE_ID == BLAKE2b-256(key)` | Unit test |
| D3 | Malformed or oversized datagram crashes the parser | T2 | 512-byte limit; strict TLV parsing; fuzzing | Fuzz target, unit tests |
| D4 | Announcement flood exhausts memory or the device list | T6 | Device table capped at 128 entries, each expiring 15 s after its last announcement; when full, the oldest unpaired entry is evicted, so forged devices cannot push paired peers out; at most 8 announcements per source address per 5 s, with the source table capped at 256 (LRU). UDP sources can be spoofed, so a determined flood can still hide unpaired devices for a while | Unit tests with floods from many sources and from one |
| D5 | Passive attacker learns device names and presence | T1 | Accepted: announcements are public by design | — |
| D6 | Forged `PAIRING_OPEN` announcement lures the user into pairing with the attacker (spec v0.1.5) | T2 | The flag only selects what `2link pair` offers; the list shows name, device ID and address, and pairing still needs the SAS comparison. The real device's screen shows either no code or, if the attacker relays to it, a different one (H1), so the user rejects. Each new device triggers at most one extra announcement, sent to broadcast addresses, never to the (spoofable) source | Unit tests: flag encoding, flag propagation between services |

### 6.2 Handshake and pairing

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| H1 | MITM during first pairing | T3 | Noise XX + 6-digit SAS from the handshake hash. Two separate handshakes produce different codes (spec §4.5). | Integration test: relay attacker yields mismatched SAS |
| H2 | Attacker guesses the SAS | T3 | One guess per attempt (~2^-20); fresh handshake per attempt; pairing only inside an explicit local window; one attempt awaiting confirmation at a time; per-source limit of 3 failures in 10 min → that source blocked for 10 min (spec §4.6) | Unit test of the rate limiter |
| H3 | User confirms without comparing | T3 | Residual risk (section 8). UI shows the code prominently and requires an explicit action on both sides. | Manual / UI review |
| H4 | Changed key passed off as a known peer | T2, T4 | `device_id` is derived from the key, so a new key is an unknown device. Trust never carries over; the UI warns on a name match; trust only after explicit re-pairing (spec §4.8). | Integration test: same name, new key → unverified + warning; IK refused |
| H5 | Unpaired device connects with IK | T4 | Responder requires the initiator key in its trust store; otherwise TCP close (spec §4.8) | Integration test |
| H6 | Forged error during handshake (oracle, downgrade) | T2 | No error frames before keys exist; connection is just closed (spec §7.1) | Unit test: handshake state never emits a plaintext error |
| H7 | Version or pattern downgrade | T2 | Single version; prologue `"2LINK/1"` binds the transcript; `kind` must stay constant; no IK → XX fallback; unknown critical TLV fields are rejected rather than silently ignored (spec §4.3) | Unit tests |
| H8 | Handshake replay | T2 | Fresh ephemeral keys per handshake, so a replayer never gets session keys. XX: a replayed message fails or stalls until `HANDSHAKE_TIMEOUT`. IK: message 1 alone is accepted by Noise, so the responder confirms keys first: the connection counts as established only after the initiator's first encrypted frame decrypts (spec §4.8, v0.1.4); until then it cannot displace a live connection | Integration test (replayed IK message 1 never establishes; live connection survives), unit tests |
| H9 | Many half-open handshakes exhaust resources | T6 | `HANDSHAKE_TIMEOUT` 10 s; `PAIR` refused outside the pairing window; at most 4 concurrent `PAIR` handshakes and one awaiting confirmation; bounded limiter table. An attacker can still occupy the slots while a window is open, which delays but cannot complete pairing without the user confirming a code | Load test |
| H10 | Key confusion between devices | T5 | Keys are per connection and direction; peer identity is the authenticated Noise static key, never a name or announced ID | Code review, unit test |

### 6.3 Session and framing

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| S1 | Eavesdropping on messages or files | T1 | ChaCha20-Poly1305 with Noise-derived keys | Packet capture shows no plaintext |
| S2 | Modifying payload or header fields | T2 | AEAD with the full header as associated data (spec §5.2) | Unit test: flip each header and payload byte → `DECRYPT_FAILED` |
| S3 | Replay, drop or reorder of frames | T2 | Strict `seq == expected` over TCP (spec §5.3) | Unit tests: duplicate, gap, reorder → fatal |
| S4 | Nonce reuse | Implementation bug | Nonces come only from the Noise CipherState counter, which advances once per frame and never resets (not even on rekey); `seq` must equal it; keys per direction; counter `2^64-1` never reached | Unit tests, code review |
| S5 | Frames spliced from another connection | T2 | `conn_id` in authenticated header; separate keys per connection | Unit test |
| S6 | Oversized `length` causes huge allocation | T2, T5 | Header validated before allocation; `MAX_PAYLOAD` 64 KiB (65 535 bytes); parser buffer bounded (spec §2.1, §2.4) | Unit tests, fuzzing |
| S7 | Malformed frames trigger memory bugs | T2, T5 | Bounds-checked parsing; ASan/UBSan in CI; fuzzing the frame parser | Fuzz target, sanitizer CI |
| S8 | Frame valid in the wrong state or stream | T5 | Per-state and per-stream allowed-type tables (spec §2.2, §6.3) | Unit tests per table entry |
| S9 | Long-lived key compromise exposes all traffic | T1 + later key theft | Ephemeral DH gives forward secrecy; periodic rekey limits per-key volume | Design review |
| S10 | TCP reset or injected FIN kills the session | T2 | Accepted for V1; reconnect with IK and resume transfers (Phase 3) | Reliability tests |

### 6.4 File transfer

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| F1 | Path traversal via file name (`../`, absolute paths, drive letters, UNC) | T5 | On the wire `FILE_NAME` may not contain `/`, `\`, control characters, or be `.`/`..` (fatal otherwise); the receiver then applies the Windows name rules on every platform (reserved characters to `_`, reserved device names prefixed, trailing dots and spaces removed) and writes only inside the download directory (spec §3.3.2, §3.3.6) | Unit tests with a malicious-name corpus |
| F2 | Overwriting existing files | T5 | Temp file created exclusively; renamed after verification without replacing; ` (n)` suffix for an existing name (spec §3.3.6) | Unit test |
| F3 | Corrupted or substituted chunks | T2, T5 | AEAD stops on-path changes (T2). Against a buggy or hostile sender (T5): Merkle root over BLAKE3 leaf hashes in the encrypted offer; hash list checked against the root before any chunk is requested; every chunk checked against its leaf before it is written; limited re-requests, then `HASH_MISMATCH` (spec §3.3.3, §3.3.4) | Unit test: bad chunk rejected and re-requested; bad hash list cancels |
| F4 | Disk exhaustion via huge declared size | T5, T6 | Size limit (`MAX_FILE_SIZE`, 64 GiB by default) and free-space check before the user is asked; the receiver never writes past `FILE_SIZE`, because chunk lengths follow from it; explicit acceptance (F7) | Unit test |
| F5 | Unbounded transfers or chunk requests | T5, T6 | Per-peer quotas on pending offers, concurrent transfers and in-flight chunks (spec §6.6). The sender treats an out-of-range index, a duplicate or 9th outstanding request and excess retries as fatal; the receiver treats unrequested or out-of-order data as fatal and buffers at most one chunk per transfer (spec §3.3.4) | Unit tests |
| F6 | Tampered partial file or resume state on disk | T7 | Every chunk of the partial file is hashed again on resume and compared with the hash list, which is checked against the root in the encrypted offer; no stored bitmap is trusted; symbolic links are not followed; owner-only permissions (spec §3.3.7) | Integration test: modified chunks fetched again |
| F7 | File pushed without the receiver's consent | T5 | Explicit per-file acceptance; no auto-accept in V1; transfer frames before acceptance are fatal (spec §3.3) | Unit, integration tests |
| F8 | Received file opened or executed automatically (malware delivery) | T5 | Never open or execute received files; no execute permission; Mark of the Web on Windows (spec §3.3) | Unit test (permissions), code review |
| F9 | A stalled transfer holds a transfer slot or partial file forever | T5 | `OFFER_TIMEOUT` and `TRANSFER_STALL_TIMEOUT` end it and the partial file is deleted (spec §3.3.5); an interrupted transfer is deleted after `PARTIAL_LIFETIME` (spec §3.3.7) | Unit test with a fake clock |
| F10 | Offering files to an old peer that silently drops them | — | Offers only to peers announcing `FILE_TRANSFER` (spec §4.3) | Unit test |
| F13 | Resume used to push a file the user did not accept | T5 | The user is skipped only if the peer's `device_id`, `TRANSFER_ID`, name, size and root all match a record written when the user accepted; a mismatch is fatal, no record means the user is asked (spec §3.3.7) | Unit test |
| F14 | Many interrupted transfers fill the disk | T5 | Every one was accepted by the user; at most `MAX_RESUMABLE` per peer are kept, for `PARTIAL_LIFETIME`; the user can cancel them while offline (spec §3.3.7) | Unit test with a fake clock |

### 6.5 Local storage

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| L1 | Private key theft from disk | T7 | Windows: encrypted with DPAPI for the current user. Linux (V1): owner-only file (`0600` in a `0700` directory); loading refuses a file that is a symlink, not a regular file, not owned by the user, or accessible to group or others, and storing refuses a directory others can write to. Secrets are never overwritten. | Unit tests (permissions, symlink, corruption, no overwrite), code review |
| L2 | Trust store tampering (pinning an attacker key) | T7 | Owner-only file (`0600` in a `0700` directory on Linux, `%LOCALAPPDATA%` on Windows), loaded with the same checks as the keystore; authenticated with keyed BLAKE2b-256 under the keystore secret `trust-store`, verified before parsing; strict parser (each `device_id` must be derived from its key, no duplicates); a file whose key is missing is refused, never re-keyed; writes replace the file atomically | Unit tests (every bit flip, wrong key, forged records, permissions, symlink) |
| L3 | Message log tampering | T7 | Hash-chained records give tamper evidence only (Phase 7) | Unit test |
| L4 | Keys left in memory or swap | T7 | `sodium_memzero` on session teardown; `sodium_mlock` for long-term keys where supported | Code review |
| L5 | Secrets in logs | Implementation bug | Never log keys, plaintext, or SAS values; log device IDs in display form only | Code review, log-grep test |

### 6.6 Per-peer resources

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| Q1 | A paired peer floods offers, transfers, chunks or messages, starving the host or other peers | T5, T6 | Per-peer quotas on top of global limits; excess refused or slowed by back-pressure, never buffered without bound (spec §6.6) | Unit, integration tests |
| Q2 | A peer fills offline message storage | T5, T6 | Per-peer cap on stored offline messages (spec §6.6, Phase 7) | Unit test |

### 6.7 Third-party cryptographic code

| ID | Threat | Actor | Mitigation | Verified by |
|----|--------|-------|------------|-------------|
| X1 | Bug or unsafe change in the Noise library; upstream is unmaintained (last commit December 2023) | Implementation bug, supply chain | Pin noise-c at a reviewed commit; build only the parts 2Link uses, with its libsodium backend; no unpinned updates; Cacophony reference vectors and the conformance tests (`tests/crypto`) run in CI on Linux (ASan/UBSan) and MSVC | Conformance tests in CI, code review of any pin change |
| X2 | `Rekey()` shim drifts from the Noise definition or desynchronises the counter, e.g. after a noise-c layout change | Implementation bug | Shim result checked against an independent libsodium computation of `REKEY(k)`; counter checked unchanged after rekey; both sides checked to stay in sync | Unit tests (`Rekey.*`) |
| X3 | Use of a freed noise-c object after an error (noise-c frees it but leaves the caller's pointer set) | Implementation bug | C++ RAII wrapper discards the raw pointer on every error return and never exposes it | Unit test of each error path under ASan, code review |

## 7. Out of scope for V1

| Item | Reason |
|------|--------|
| Attackers with root/admin or physical access to an endpoint | Can read the keystore and memory; no endpoint software defends this |
| Compromised OS, keystore or cryptographic libraries | Assumption (section 5) |
| Traffic analysis (timing, sizes, who talks to whom) | No padding or cover traffic in V1 |
| Hiding device presence on the LAN | Discovery is public by design (D5) |
| Internet attackers, NAT traversal, relays | V2 / V3 |
| Group messaging, multi-device accounts | Non-goals |
| Post-quantum security | Curve25519 only; revisit when vetted PQ Noise patterns are available |
| Denial of service by an on-path attacker dropping all traffic | Cannot be prevented; only detected (idle timeout) |
| Side channels in cryptographic primitives | Delegated to libsodium |

## 8. Residual risks

| Risk | Impact | Why accepted / follow-up |
|------|--------|--------------------------|
| User confirms the SAS without comparing (H3) | MITM succeeds at pairing | Usability limit; consider a QR fingerprint or longer code in v0.2 |
| 6-digit SAS (~20 bits) | 1 in 10^6 MITM success per attempt | One guess per attempt, explicit pairing window, per-source rate limiting; longer code later |
| Malicious paired device (T5) | Can send hostile but well-formed content | Mitigated by input validation (F1–F8, S6–S8) and per-peer quotas (Q1–Q2), not by crypto. Users should only pair devices they control. |
| Injected TCP resets (S10) | Sessions drop | Fast IK reconnect and transfer resume |
| Hash chain only gives tamper evidence (L3) | A compromised endpoint can delete messages | Documented limitation |
| Device names leak on the LAN (D5) | Presence and naming visible | Users choose neutral names |
| Private key readable by the user's own processes on Linux (L1) | Malware running as the user can copy the identity key and impersonate the device | Same exposure as an SSH key; an unlocked Secret Service keyring is readable by those processes too. Out of scope like other endpoint compromise; a libsecret backend may follow |
| Trust store rollback (L2) | Someone who can write the user's files can put back an older, validly authenticated trust store, restoring a peer the user removed | The MAC proves the file came from this device, not that it is the latest version. Such an attacker already runs as the user (see L1). A version counter kept in the keystore would close this; revisit with libsecret |
| Unmaintained Noise library (X1) | Upstream security fixes will not arrive | Pinned and reviewed in-house; conformance tests in CI; revisit if a maintained, MSVC-capable library appears |

## 9. Maintenance

Update this document when:

- the protocol spec changes version;
- a new transport (UDP, relay) or feature (multipath, sync) is added;
- a security bug is found: add the threat, its mitigation and a regression test.

Each threat ID stays stable so tests and commits can reference it (e.g. `test: F1
path traversal corpus`).
