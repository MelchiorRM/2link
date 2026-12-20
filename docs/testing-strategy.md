# 2Link Testing Strategy v0.3

Defines how 2Link is verified: which tests exist, at which level, with which pass
criteria. Tests are defined here **before** the features they cover.

References: [protocol-spec.md](protocol-spec.md) ("spec §x"),
[threat-model.md](threat-model.md) (threat IDs such as `S6`, `F1`).

## 1. Principles

1. **Every threat has a test.** Each threat ID in the threat model maps to at least
   one test in section 4, or is explicitly marked as review-only.
2. **Every bug gets a regression test** before the fix is merged.
3. **Baseline first.** Plain TCP performance is measured before streams, UDP or
   multipath are added, and every later feature is compared against that baseline.
4. **Measured, not asserted.** Performance claims come with method, hardware and raw
   numbers (section 6).
5. **Sanitizers are always on in CI.** A test that only passes without ASan/UBSan
   is a failing test.

## 2. Test levels

| Level | What | Where | Runs |
|-------|------|-------|------|
| Unit | One module in isolation (framing, crypto wrappers, state machines, TLV, file-name sanitizer) | `tests/<module>/`, GoogleTest | Every build, CI |
| Property / fuzz | Parsers and decoders on random and mutated input | `tests/fuzz/`, libFuzzer | CI (60 s per target), nightly (longer) |
| Integration | Two endpoints in one process over loopback TCP: handshake, pairing, messaging, transfer, failure injection | `tests/integration/` | Every build, CI |
| System | Two `2link` processes, then two physical PCs on a LAN | `tests/system/` scripts | Manual / before each milestone |
| Benchmark | Throughput, latency, CPU | `bench/` | Manual, results recorded in `docs/benchmarks/` |

### 2.1 Conventions

- Test names reference threat IDs where relevant: `TEST(PathSanitizer, F1_RejectsDotDot)`.
- Integration tests use a fake clock and an in-memory transport where possible, so
  timeouts (spec §6.5) are tested without sleeping.
- Each fuzz target keeps a seed corpus in `tests/fuzz/corpus/` (or a per-target
  subdirectory). Crashes found by fuzzing are added to the corpus as regression inputs.

## 3. Tooling and CI

| Tool | Purpose | Status |
|------|---------|--------|
| GoogleTest + CTest | Unit and integration tests | In use |
| ASan + UBSan | Memory errors, undefined behaviour (`asan`, `ci` presets) | In use |
| libFuzzer (Clang) | Coverage-guided fuzzing (`fuzz` preset) | In use (frame parser) |
| Fuzz replay driver | Replays corpus and crash files with GCC/MSVC | In use |
| MSVC `/W4 /WX` | Windows build (`msvc` preset) | In use |
| `tc netem` | Delay, loss, reordering, rate limits on Linux | Phase 3 |
| `iperf3` | Raw TCP throughput ceiling | Phase 2 |
| Wireshark / `tcpdump` | Confirm no plaintext on the wire (S1) | Phase 1 |
| Coverage (`gcov` / `llvm-cov`) | Find untested code; no hard threshold | Phase 1 |
| ThreadSanitizer | Data races once the networking core is multi-threaded | Phase 1 |

### 3.1 CI pipeline

| Job | Runner | Checks |
|-----|--------|--------|
| `linux` | Ubuntu 24.04, GCC | Build with `-Werror`, ASan + UBSan, all CTest tests |
| `windows` | Windows 2022, MSVC | Build with `/WX`, all CTest tests |
| `fuzz` | Ubuntu 24.04, Clang | Each fuzz target for 60 s |

Planned: a nightly job that fuzzes each target for 30 minutes and keeps its corpus,
and a TSan job once threads are introduced.

A change is mergeable only when all jobs pass.

## 4. Security tests

One row per threat ID. **Phase** is when the test must exist (before the feature
is called done). Status: `done`, `partial`, `planned`, `review` (verified by code or
design review, no automated test).

### 4.1 Discovery

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| D1 | Forged announcement reuses a trusted peer's name with a foreign key | Integration | Shown as unverified; IK to it fails; trust store unchanged | 1 | done (loopback UDP + TCP) |
| D2 | Announcement with `DEVICE_ID != BLAKE2b-256(key)` | Unit | Dropped | 1 | done |
| D3 | Fuzz the announcement parser; malformed TLV corpus; datagram > 512 bytes | Fuzz, unit | No crash; every malformed input dropped | 1 | done (`fuzz_announcement`) |
| D4 | 10 000 announcements from distinct IDs and sources | Unit | Device table stays at its cap; memory bounded; old entries expire | 1 | done |
| D5 | — | — | Accepted risk | — | n/a |
| D6 | Forged or real `PAIRING_OPEN`: encoding, malformed value, propagation, cleared when the window closes | Unit | Flag round-trips; non-empty value dropped; other service sees it set and cleared | 1 | done (spec v0.1.5) |

### 4.2 Handshake and pairing

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| H1 | Relay attacker runs separate XX handshakes with each side | Integration | The two SAS values differ; neither side stores the attacker key unless confirmed | 1 | done |
| H1 | SAS known-answer vectors (fixed `h` → expected 6 digits) | Unit | Matches spec §4.5 exactly, incl. zero padding | 1 | done |
| H2 | 3 failed pairings from source A in 10 min, then a 4th from A and one from B | Unit (fake clock) | A refused without handshake, B accepted; A accepted again after 10 min; limiter table capped at 256 sources | 1 | done |
| H2 | `PAIR` outside the pairing window; window expiry; window after a successful pairing | Unit (fake clock) | Refused outside the window; window closes after 5 min or one success; `RECONNECT` unaffected | 1 | done |
| H3 | — | Review | UI requires explicit confirm on both sides | 8 | review |
| H4 | Peer reappears with the same name and a new key | Integration | Shown as unknown + identity-change warning; IK refused; old record kept until explicit re-pair | 1 | done (loopback `NodeTest`) |
| H5 | Unpaired key attempts IK | Integration | Responder closes TCP; no session; no frame sent | 1 | done (loopback `NodeTest`) |
| H6 | Every handshake failure path | Unit | No bytes written before close; error reported locally only | 1 | done |
| H7 | Wrong prologue; `kind` changes mid-handshake; IK failure | Unit, integration | Handshake fails; no XX fallback | 1 | done |
| H7 | TLV list: unknown optional tag (`0x7F`), unknown critical tag (`0x80`, `0xFF`), duplicate known and unknown tags, missing required tag, truncated value | Unit, fuzz | Optional ignored; every other case rejects the whole list | 1 | done (`fuzz_handshake_payload`) |
| H8 | Replay a captured handshake message | Integration | Handshake fails | 1 | done (found and fixed the IK replay issue, spec v0.1.4) |
| H9 | Open many TCP connections that never complete the handshake | Integration (fake clock) | At most 4 `PAIR` handshakes and one `AWAIT_CONFIRM` at a time; extra connections closed; all time out after 10 s; memory bounded | 1 | done (20 sockets; real 10 s timeout) |
| H10 | Two peers connected at once | Integration | Frames from peer A's connection never decrypt under peer B's keys; identity always from the Noise static key | 1 | done |
| H10 | — | Review | No code path derives identity from name or announcement | 1 | review |

### 4.3 Session and framing

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| S1 | Capture a session with `tcpdump`; search for known plaintext | System | Plaintext absent | 1 | done (TCP proxy capture instead of `tcpdump`: no message text, device names or SAS on the wire) |
| S2 | Flip each bit of header and payload of an encrypted frame | Unit | Every flip is fatal and no plaintext is returned; flips that leave `conn_id`, `seq` and `length` intact (payload, type/stream variants) → `DECRYPT_FAILED`, the rest are caught earlier by the parser or the `conn_id`/`seq` checks | 1 | done |
| S3 | Duplicate, skipped and swapped `seq` | Unit | Fatal `REPLAY_DETECTED` | 1 | done |
| S4 | Encrypt N frames with a rekey in the middle; compare `seq` with both CipherState counters | Unit | `seq` == sender counter == receiver counter for every frame; counter not reset by rekey; no (key, nonce) pair repeats; connection closes before counter `2^64-1` | 1 | done |
| S4 | — | Review | No code sets a nonce manually; only the CipherState chooses nonces | 1 | review |
| S5 | Replay a frame from connection A on connection B | Integration | Rejected (`conn_id` mismatch or decrypt failure) | 1 | done |
| S6 | Header with `length` above limits, split and unsplit | Unit | Rejected after the header; buffer never exceeds `kMaxFrameSize` | 0 | done |
| S7 | Fuzz the frame parser; random garbage under ASan/UBSan | Fuzz, unit | No crash or sanitizer report; chunking-invariant results | 0 | done |
| S8 | Every (state, frame type) and (stream, frame type) pair from spec §2.2 and §6.3 | Unit | Allowed pairs accepted; all others fatal | 0 / 1 | done (stream rules, state and role tables, end-to-end samples) |
| S9 | — | Review | Ephemeral keys used; session keys zeroed on teardown | 1 | review |
| S10 | Inject a TCP reset mid-transfer | Integration | IK reconnect succeeds; transfer resumes (see R2) | 3 | planned |

### 4.4 File transfer

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| F1 | Malicious name corpus: `../x`, `/etc/passwd`, `C:\x`, `\\host\share`, `CON`, `a/b`, NUL and control chars, empty, 4 KiB long, Unicode tricks | Unit | Every name rejected or reduced to a safe final component inside the download dir | 2 | done (2.3 wire rules, 2.4 local names) |
| F2 | Receive a file whose name already exists | Unit | Existing file untouched; unique name chosen; temp file renamed only after verification | 2 | done (2.4) |
| F3 | Merkle test vectors (0, 1, 2, 3, 5 chunks; last chunk short) | Unit | Roots match vectors computed independently from the BLAKE3 reference implementation | 2 | done (2.2, vectors from the Rust BLAKE3) |
| F3 | Corrupt one chunk after the sender's check; substitute a chunk from another file; send a hash list that does not match the root | Integration | Bad chunk rejected and re-requested, `HASH_MISMATCH` after 2 retries; bad hash list cancelled before any chunk request; final file matches the source | 2 | done (unit 2.5; over TCP 2.8, a corrupting sender via a test hook) |
| F3 | Change the source file after offering it | Integration | Sender cancels with `SOURCE_CHANGED`; receiver deletes its partial file | 2 | done (unit 2.5; over TCP 2.8) |
| F4 | Offer a file larger than free space or the size limit | Unit | Offer refused before any write | 2 | done (2.4 free space, 2.5 size limit and rejection before asking) |
| F5 | Out-of-range chunk index; duplicate and 9th outstanding request; 3rd retry; 9th pending offer; 5th accepted transfer; unrequested, out-of-order and oversized `CHUNK_DATA`; reused stream ID and `TRANSFER_ID` | Unit | Each fatal case closes with `PROTOCOL_ERROR`; 9th offer rejected with `TRANSFER_LIMIT`; 5th accepted transfer waits for a slot | 2 | done (2.5) |
| F6 | Modify, shorten, delete, or replace by a symbolic link a partial file on disk, then resume | Integration | Modified and missing chunks re-fetched; link not followed; final file matches the source | 3 | unit done (3.3: modified, longer, missing, directory, symbolic and hard links); re-fetch over TCP planned |
| F7 | Send `CHUNK_DATA` / `TRANSFER_COMPLETE` for an offer the user has not accepted; user rejects an offer | Unit, integration | Fatal before acceptance; nothing written to disk; rejected offer leaves no file | 2 | unit done (2.5); end-to-end in 2.8 |
| F8 | Receive a file named `run.sh` / `setup.exe` with executable content | Unit | No execute bit on Linux; Mark of the Web stream on Windows; nothing launched | 2 | done (2.4) |
| F8 | — | Review | No code path opens or executes received files | 2 | review |
| F9 | Unanswered offer; accepted transfer whose peer stops sending or requesting | Unit (fake clock) | Rejected or cancelled with `TRANSFER_TIMEOUT` at 300 s / 60 s; partial file deleted | 2 | done (2.5) |
| F10 | Peer without `FILE_TRANSFER` | Unit | No offer sent and no bulk connection opened; user told the peer's 2link is too old | 2 | done |
| F11 | Transfer codec round trips and malformed payloads (every frame type, wrong lengths, bad `FILE_NAME`, `CHUNK_SIZE` other than 256 KiB) | Unit, fuzz | Round trips exact; every malformed payload rejected; fuzzing finds no crash | 2 | done (2.3) |
| F12 | End to end: 0-byte, 1-byte, 256 KiB, 256 KiB + 1, 10 MiB random files, both directions at once, chat during a transfer | Integration | Files byte-identical; chat delivered; no leftover temp files | 2 | done (2.8; found the crossed bulk connection race fixed in spec v0.2.1) |
| F13 | Repeated offer with another name, size or root; from another peer; with no or an expired record | Unit | Mismatch fatal; other peer, no record and expired record: the user is asked | 3 | done (engine 3.4, node records 3.5) |
| F14 | 17th resumable transfer; record older than 24 h | Unit (fake clock) | 17th works but is not kept; expired record and partial file deleted | 3 | done (store 3.3, node deletes expired partial files 3.5) |
| F15 | `TRANSFER_RESUME` round trips; wrong bitmap length, unused bits set, gap or overlap, after a `CHUNK_REQUEST`, on a first offer, without the feature bit | Unit, fuzz | Round trips exact; every invalid frame fatal; fuzzing finds no crash | 3 | done (3.4; fuzzed in CI from 3.4) |
| F16 | Connection lost after the receiver's rename, before the sender reads `TRANSFER_COMPLETE` | Integration | Sender reports success after reconnecting; no second file, user not asked | 3 | engine done (3.4); over TCP in 3.7 |
| F17 | Resume with a v0.2 peer (no `TRANSFER_RESUME` bit) | Unit | Transfer fails as in v0.2; partial file deleted; no repeated offer | 3 | done (engine 3.4, node 3.5) |

### 4.5 Local storage

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| L1 | Store, then load with the file made group/other-readable, replaced by a symlink or a directory; store into a group-writable directory; store twice; damage the file | Unit | Stored file `0600` in a `0700` directory; every unsafe case `kInsecurePermissions`; second store `kAlreadyExists` and the original kept; damage `kCorrupt`; on Windows the raw secret never appears in the file | 1 | done |
| L1 | — | Review | Private key only goes through the keystore API; a damaged key is never replaced automatically | 1 | review |
| L2 | Edit the trust store file | Unit | Integrity check fails; store refused | 1 | done (every bit flip, truncation, wrong key, forged but authenticated records) |
| L2 | File permissions after creation | Unit (Linux) | `0600` | 1 | done (also: group-readable file and symlink refused) |
| L3 | Modify, delete or reorder a message record | Unit | Hash chain verification fails | 7 | planned |
| L4 | — | Review | `sodium_memzero` on every key buffer at teardown | 1 | review |
| L5 | Run integration tests with debug logging; grep logs for key bytes, plaintext markers, SAS | Integration | No match | 1 | done (the library has no logging; a full pair + chat writes nothing to stdout/stderr) |

### 4.6 Per-peer resources

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| Q1 | Peer A exceeds each quota in spec §6.6 while peer B chats and transfers | Integration | A's excess refused or back-pressured as specified; A's memory use stays bounded; B's chat latency and transfer unaffected | 2 | done (2.8: 9th offer refused, 5th accepted waits, chat round trip < 500 ms during 256 MiB; memory bounded by the engine's pull model, not measured) |
| Q1 | Message larger than 60 KiB; 1 000 messages per second | Unit | Oversized message fatal; flood slowed by back-pressure, not buffered | 1 | done (50/s; reading pauses) |
| Q2 | Fill offline storage for one peer | Unit | Cap enforced per peer; other peers' storage unaffected | 7 | planned |

### 4.7 Third-party cryptographic code

| ID | Test | Level | Pass criterion | Phase | Status |
|----|------|-------|----------------|-------|--------|
| X1 | Cacophony vectors for `Noise_XX` and `Noise_IK` `25519_ChaChaPoly_BLAKE2b` | Unit | Every handshake and transport ciphertext matches byte for byte, on Linux and MSVC | 1 | done |
| X1 | — | Review | Any change of the pinned noise-c commit is reviewed and reruns the conformance tests | 1 | review |
| X2 | Shim `Rekey()` versus libsodium `REKEY(k)`; counter after rekey; one-sided rekey; old key after rekey | Unit | Keys equal; counter unchanged; one-sided rekey fails decryption; old key fails | 1 | done |
| X3 | Force every noise-c constructor and handshake call to fail through the wrapper | Unit (ASan) | No use-after-free; wrapper holds no pointer after an error | 1 | done |

## 5. Reliability tests

| ID | Scenario | Level | Pass criterion | Phase | Status |
|----|----------|-------|----------------|-------|--------|
| R1 | Kill the receiver at 10 %, 50 %, 99 % of a 1 GiB transfer; restart; resume | Integration, system | File completes; final hash matches; bytes re-sent ≤ one chunk per in-flight request | 3 | done (3.7: integration at 10/50/99 % of 8 MiB, receiver restarted after the proxy stops at an exact byte; system `kill -9` of 1 GiB in `tests/system/resume_system.py`) |
| R2 | Drop the TCP connection (reset, cable pull, Wi-Fi off) mid-transfer | System | IK reconnect and resume without user action; same criteria as R1 | 3 | done (3.7: connection reset by the proxy; system: 100 % loss until both sides notice, 42 s, then automatic resume) |
| R3 | Sender restarts mid-transfer; same with the source file changed meanwhile | Integration | Resumes with no verified chunk re-sent; changed file not offered, user told | 3 | done (3.5) |
| R4 | Crash during chunk write (kill -9 with a chunk half written) | Integration | On resume the half-written chunk fails its hash and is requested again | 3 | done (3.7: half of a verified chunk zeroed, and the partial file shortened mid-chunk; each requested again) |
| R5 | Idle peer disappears | Integration (fake clock) | Detected within `IDLE_TIMEOUT` (45 s); state `CLOSED` | 1 | done (`Connection.IdlePeerTimesOut`) |
| R6 | Both peers connect at once | Integration | Exactly one primary connection survives (spec §6.4) | 1 | done (`CrossedPrimariesKeepTheLowerInitiator`) |
| R7 | Rekey under load: force `REKEY` every 1 000 frames during a transfer | Integration | No decrypt failures; transfer completes | 1 | partial (rekey covered at session level; not yet under a running transfer) |
| R8 | Messages sent while the peer is offline | Integration | Delivered once after reconnect, in order, no duplicates | 7 | planned |
| R9 | Impairment matrix (5.1) | System | All transfers complete with a correct hash; no crash or hang | 3 | done (3.7: system matrix with real CLIs, `tc netem` in a user network namespace, no root needed; integration: four resets in one transfer) |

**"Bytes re-sent"** is measured by counting `CHUNK_DATA` frames per chunk index on
the sender; any verified chunk sent twice fails R1–R3.

### 5.1 Network impairment matrix (`tc netem`)

Applied to the sender's interface, or to a veth pair between two network namespaces
for automated runs.

| Delay | Loss | Extra |
|-------|------|-------|
| 0 ms | 0 % | — (baseline) |
| 20 ms ± 5 ms | 0.1 % | — |
| 100 ms | 1 % | 25 % reordering |
| 20 ms | 5 % | — |
| 0 ms | 0 % | Rate limited to 10 Mbit/s |
| 0 ms | 0 % | Link down for 10 s mid-transfer |

## 6. Performance tests

### 6.1 Method

- **Hardware:** two PCs on a gigabit Ethernet switch, no other traffic. Record CPU
  model, OS, NIC, link speed **and storage throughput (P0)** with every result.
- **Builds:** `release` preset only. Never benchmark sanitizer builds.
- **Repetition:** 5 runs per configuration; report the median and min/max.
- **Storage:** results are committed to `docs/benchmarks/<date>-<topic>.md` with the
  raw numbers and the exact commit hash.

### 6.2 Throughput

| ID | Measurement | Target (V1) | Phase |
|----|-------------|-------------|-------|
| P0 | Storage throughput: sequential read of a 4 GiB file on the sender's source disk, sequential write of 4 GiB to the receiver's download directory (`fio` on Linux, `diskspd` on Windows, page cache bypassed) | Ceiling reference, no target | 2 |
| P1 | `iperf3 -t 30` TCP between the two PCs | Ceiling reference, no target | 2 |
| P2 | 2Link transfer of a 4 GiB random file over the bulk connection, disk to disk | ≥ 80 % of min(P1, P0 read, P0 write) | 2 |
| P3 | Same as P2 from and to a RAM disk | ≥ 85 % of P1 (removes storage from the path) | 2 |
| P4 | Loopback microbenchmark: frame encode + AEAD + parse, one core | Report Gbit/s; must exceed 1 Gbit/s so crypto is not the bottleneck | 1 |
| P5 | CPU utilization during P2 (sender and receiver) | Report; no target in V1 | 2 |

### 6.3 Latency

| ID | Measurement | Target (V1) | Phase |
|----|-------------|-------------|-------|
| L-1 | Chat round-trip (`MSG` → echo), idle link, 1 000 samples | Report p50 / p99 | 1 |
| L-2 | Chat round-trip while a P2 transfer saturates the link | p99 ≤ 50 ms and ≤ idle p99 + 20 ms | 4 |
| L-3 | Same as L-2 but chat and bulk on **one** TCP connection | Report; expected to be much worse (shows head-of-line blocking, justifies spec §6.4) | 4 |
| L-4 | Time from TCP connect to `ESTABLISHED` with IK | Report p50 / p99 | 1 |

L-1 and L-2 timestamps come from one monotonic clock on the sender (round trip), so
the two PCs need no clock synchronization.

### 6.4 Baseline rule

P0–P5 and L-1–L-4 on plain TCP form the **V1 baseline**. The UDP transport (V2) and
multipath must report the same measurements against it, and QUIC is measured in the
same setup as the reference.

## 7. Acceptance tests (V1)

| # | Criterion | Verified by |
|---|-----------|-------------|
| 1 | Two PCs pair securely and authenticate on reconnect | H1, H4, H5, system test of pairing + IK reconnect |
| 2 | Encrypted messages and reliable file transfer | S1, S2, F3, P2 |
| 3 | Interrupted transfers resume without re-sending verified chunks | R1–R4 |
| 4 | Chat stays responsive during bulk transfer; concurrent transfers work | L-2, F5, concurrent-transfer integration test |
| 5 | Offline messages sync after reconnection | R8 |
| 6 | Measured performance on gigabit Ethernet | P0–P5 report |
| 7 | All automated correctness and robustness tests pass | CI green on all jobs |

## 8. Definition of done (per feature)

A feature is done when:

1. Its rows in sections 4–6 exist as tests and pass, or are marked `review` with the
   review recorded in the pull request.
2. CI passes on Linux (sanitizers), Windows (MSVC) and fuzzing.
3. Every new parser of remote input has a fuzz target and a seed corpus.
4. The threat model and this document are updated if the feature adds a threat or
   changes a limit.
