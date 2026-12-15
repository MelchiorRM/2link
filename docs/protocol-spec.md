# 2Link Protocol Specification v0.3

Status: **draft** (2026-12-16). Applies to protocol version `1` (V1: LAN, direct
TCP). v0.1 was frozen on 2026-11-27; the Noise library proof-of-concept confirmed
sections 4 and 5 (`docs/noise-poc-results.md`).

v0.2 (Phase 2) defines file transfer: the payloads of the transfer frames, a new
`HASH_LIST` frame, the Merkle tree over BLAKE3 chunk hashes, how received files are
written (section 3.3), the `FILE_TRANSFER` feature bit and `TCP_PORT` tag (section
4.3) with the bulk connection's address (section 6.4), transfer timers
and limits (sections 6.5, 6.6) and transfer reason codes (section 7.3). Frames,
handshake, session and discovery are unchanged, so v0.2 and v0.1 peers still pair
and chat; a v0.2 peer does not offer files to a v0.1 peer.

v0.3 (Phase 3) lets a transfer continue after its connection is lost or a program
restarts (section 3.3.7): the sender offers the file again with the same
`TRANSFER_ID`, and the receiver answers with a `TRANSFER_RESUME` frame listing the
chunks it already has. It adds the `TRANSFER_RESUME` feature bit (section 4.3) and
changes when a partial file is deleted (section 3.3.6). Peers without the bit work as
in v0.2.

v0.2.1 (2026-12-14) changes who opens the bulk connection (section 6.4): always the
initiator of the primary connection, asked by the other device with a new
`BULK_REQUEST` control frame (section 3.1). In v0.2, both devices could open one at
the same moment; transfers then started on both connections and failed when the
duplicate was closed.

v0.1.1 (2026-11-27) is an erratum to v0.1: encrypted frames are limited to the Noise
message size of 65 535 bytes (section 2.1, section 11). Nothing else changes.
v0.1.2 (2026-11-27) rewords where the private key is stored (section 4.1); this is
local storage only, with no change on the wire.
v0.1.3 (2026-11-27) states two rules the v0.1 text left implicit: the responder's
`ROLE` (section 6.4) and that `CLOSE` after a receive error is still sent (section 7.1).
v0.1.4 (2026-11-28) adds key confirmation to IK reconnection (section 4.8): a replayed
IK message 1 could otherwise make the responder treat an attacker as a connected peer.
v0.1.5 (2026-11-29) changes discovery only (section 8.1): announcements go to each
interface's broadcast address, and an optional `PAIRING_OPEN` tag marks devices with
an open pairing window. Receivers of v0.1.4 ignore the tag (it is not critical).

Key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Conventions

- All multi-byte integers are unsigned and **big-endian** (network byte order).
- `u8`, `u16`, `u32`, `u64` denote unsigned integers of 8, 16, 32, 64 bits.
- `||` denotes byte concatenation.
- Strings are UTF-8, length-prefixed, never NUL-terminated.
- A receiver MUST treat any violation of a MUST rule in this document as a fatal
  protocol error for the connection (section 7).

## 2. Frame format

Every byte on a 2Link TCP connection belongs to a frame. A frame is a fixed
28-byte header followed by a payload of exactly `length` bytes.

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
+---------------+---------------+---------------+---------------+
|    version    |     type      |     flags     |   reserved    |   0
+---------------+---------------+---------------+---------------+
|                           stream_id                           |   4
+---------------------------------------------------------------+
|                                                               |   8
+                            conn_id                            +
|                                                               |  12
+---------------------------------------------------------------+
|                                                               |  16
+                              seq                              +
|                                                               |  20
+---------------------------------------------------------------+
|                            length                             |  24
+---------------------------------------------------------------+
|                    payload (length bytes) ...                 |  28
```

| Field | Type | Rule |
|-------|------|------|
| `version` | u8 | MUST be `1`. |
| `type` | u8 | Frame type, section 3. Unknown values are fatal. |
| `flags` | u8 | No flags are defined in v0.1. MUST be `0`. |
| `reserved` | u8 | MUST be `0`. |
| `stream_id` | u32 | Logical stream, section 2.2. |
| `conn_id` | u64 | Connection identifier, section 2.3. |
| `seq` | u64 | Per-direction frame sequence number, section 5.3. |
| `length` | u32 | Payload length in bytes, including the AEAD tag if present. |

### 2.1 Size limits

| Constant | Value |
|----------|-------|
| `HEADER_SIZE` | 28 bytes |
| `MAX_PAYLOAD` | 65 535 bytes (the Noise message limit) |
| `AEAD_TAG_SIZE` | 16 bytes |

- A receiver MUST validate the full header before reading or allocating for the
  payload. A `length` above the limit for the frame type is fatal.
- An encrypted frame's `length` (ciphertext and tag) MUST be at least
  `AEAD_TAG_SIZE` and at most `MAX_PAYLOAD`, so it carries at most 65 519 bytes of
  plaintext.
- A `HANDSHAKE` frame's `length` MUST be at least 1 and at most `MAX_PAYLOAD`, so a
  Noise message is at most 65 534 bytes (section 4.2).
- A receiver MUST NOT allocate memory sized from an unvalidated `length`.

`MAX_PAYLOAD` is the Noise limit on any message, handshake or transport. Larger
application units are split across several frames: a 256 KiB file chunk, the unit
of hashing and resume, travels as several `CHUNK_DATA` frames (section 3.3.4).

### 2.2 Streams

| `stream_id` | Stream | Carries |
|-------------|--------|---------|
| `0` | Control | Handshake, pairing, keepalive, rekey, close |
| `1` | Messaging | Chat messages, acks, sync |
| `2 .. 2^32-1` | Transfer | One stream per file transfer |

Each frame type is valid on exactly one stream class (section 3). A frame on the
wrong stream is fatal.

In V1, control and messaging travel on the **primary** connection and transfer
streams on a separate **bulk** connection (section 6.4), so bulk traffic cannot
block chat behind it in a single TCP byte stream.

### 2.3 Connection ID

- The initiator picks `conn_id` as 64 random bits from a CSPRNG and sets it in its
  first `HANDSHAKE` frame.
- Every later frame on that TCP connection, in both directions, MUST carry the
  same `conn_id`. A mismatch is fatal.
- In V1 `conn_id` only binds frames to their connection. It does not provide
  connection migration; that needs the V2 UDP transport.

### 2.4 Parsing over TCP

TCP delivers a byte stream, not frames. A conforming parser MUST:

- buffer partial headers and partial payloads across reads;
- extract every complete frame from a single read;
- reassemble frames that span several reads;
- bound its buffer at `HEADER_SIZE + MAX_PAYLOAD`.

## 3. Frame types

A frame is either **plaintext** (no tag, before session keys exist) or
**encrypted** (ChaCha20-Poly1305, section 5.2). Only `HANDSHAKE` is plaintext.

### 3.1 Control (stream 0)

| Value | Name | Enc | Payload |
|-------|------|-----|---------|
| `0x01` | `HANDSHAKE` | no | Section 4.2 |
| `0x02` | `PAIR_CONFIRM` | yes | empty |
| `0x03` | `PAIR_REJECT` | yes | `reason: u16` (error code, section 7) |
| `0x04` | `PING` | yes | `nonce: u64` |
| `0x05` | `PONG` | yes | `nonce: u64` (echo of `PING`) |
| `0x06` | `REKEY` | yes | empty |
| `0x07` | `CLOSE` | yes | `code: u16, reason_len: u16, reason: [reason_len] u8` (UTF-8, `reason_len <= 256`) |
| `0x08` | `BULK_REQUEST` | yes | empty (v0.2.1): open the bulk connection, section 6.4 |

### 3.2 Messaging (stream 1)

| Value | Name | Enc | Payload |
|-------|------|-----|---------|
| `0x10` | `MSG` | yes | Defined in Phase 7 spec |
| `0x11` | `MSG_ACK` | yes | Defined in Phase 7 spec |
| `0x12` | `SYNC_REQUEST` | yes | Defined in Phase 7 spec |
| `0x13` | `SYNC_RESPONSE` | yes | Defined in Phase 7 spec |

V1 Phase 1 uses `MSG` with payload `text_len: u32, text: [text_len] u8` (UTF-8),
until the persistent message format replaces it.

### 3.3 Transfer (stream >= 2)

| Value | Name | Enc | Sent by | Payload |
|-------|------|-----|---------|---------|
| `0x20` | `TRANSFER_OFFER` | yes | sender | TLV list, section 3.3.2 |
| `0x21` | `TRANSFER_ACCEPT` | yes | receiver | empty |
| `0x22` | `TRANSFER_REJECT` | yes | receiver | `reason: u16` (section 7.3) |
| `0x23` | `CHUNK_REQUEST` | yes | receiver | `index: u32` |
| `0x24` | `CHUNK_DATA` | yes | sender | `index: u32, offset: u32, data: [length - 16 - 8] u8` |
| `0x25` | `CHUNK_ACK` | yes | receiver | `index: u32` |
| `0x26` | `TRANSFER_CANCEL` | yes | either | `reason: u16` (section 7.3) |
| `0x27` | `TRANSFER_COMPLETE` | yes | receiver | empty |
| `0x28` | `TRANSFER_RESUME` | yes | receiver | `first_index: u32, bitmap: [ceil(n / 8)] u8` (v0.3), section 3.3.7 |
| `0x29` | `HASH_LIST` | yes | sender | `first_index: u32, hashes: [32 * n] u8` (v0.2) |

The **sender** is the side that sent the `TRANSFER_OFFER`; the other side is the
**receiver**. Either peer can be the sender of some transfers and the receiver of
others at the same time. A frame sent by the wrong side, a payload of the wrong
length, or a fixed-size payload with trailing bytes is fatal (`PROTOCOL_ERROR`).

**File acceptance.**

- A transfer starts only after the receiving user explicitly accepts its
  `TRANSFER_OFFER`. V1 has no automatic acceptance. Resuming a transfer the user
  has already accepted (section 3.3.7) does not ask again.
- Any transfer frame other than `TRANSFER_OFFER` or `TRANSFER_CANCEL` for a transfer
  the receiver has not accepted is fatal (`PROTOCOL_ERROR`).
- Received files MUST NOT be opened or executed automatically. They are written
  without execute permission, and on Windows SHOULD carry the "downloaded from
  another computer" zone marker (Mark of the Web).

Value `0x00` and all unlisted values are invalid in v0.3.

#### 3.3.1 Overview

One file is one transfer, and one transfer is one stream. Transfers run on the bulk
connection (section 6.4), opened when the first file is offered. A peer that
did not announce `FEATURES` bit `FILE_TRANSFER` on its primary connection (section
4.3) MUST NOT be sent a `TRANSFER_OFFER`, and a bulk connection is not opened to it.

```
sender                                   receiver
  | TRANSFER_OFFER (name, size, root) ---->|  user decides
  |<---------------------- TRANSFER_ACCEPT |  (or TRANSFER_REJECT: done)
  | HASH_LIST ... ------------------------>|  rebuilds the tree, checks root
  |<--------------------- CHUNK_REQUEST i  |  at most 8 outstanding
  | CHUNK_DATA i, offset 0 --------------->|
  | CHUNK_DATA i, offset 65 511 ---------->|  ... until the chunk is complete
  |<------------------------- CHUNK_ACK i  |  chunk hash verified and written
  |               ...                      |
  |<-------------------- TRANSFER_COMPLETE |  file verified and renamed
```

**Stream IDs.** The sender picks a new `stream_id` for each offer: even values
(2, 4, ...) if it initiated the bulk connection, odd values (3, 5, ...) if it
accepted it, so the two peers never pick the same one. Each side's IDs MUST increase
on a connection (gaps are allowed) and are never reused. On receiving a frame:

- `TRANSFER_OFFER` on a peer-parity ID above every ID the peer has used opens a
  transfer. On any other ID it is fatal.
- Another frame on a stream that is open belongs to that transfer.
- Another frame on a stream that existed but has ended is discarded (section 3.3.5).
- Another frame on a stream that never existed is fatal.

Either side MAY send `TRANSFER_CANCEL` at any point; it ends the transfer. When the
bulk connection is lost, its transfers are interrupted: section 3.3.7 says which can
be resumed on a later connection. The others fail.

#### 3.3.2 Offer

`TRANSFER_OFFER` carries a TLV list with the encoding and criticality rules of
section 4.3:

| Tag | Name | Value | Rule |
|-----|------|-------|------|
| `0x01` | `TRANSFER_ID` | 16 bytes, random (CSPRNG) | Required. Identifies the transfer across connections (section 3.3.7). |
| `0x02` | `FILE_NAME` | UTF-8, 1..255 bytes | Required. Rules below. |
| `0x03` | `FILE_SIZE` | u64 | Required. Exact size in bytes; `0` is allowed. |
| `0x04` | `CHUNK_SIZE` | u32 | Required. MUST be `CHUNK_SIZE` (262 144). |
| `0x05` | `ROOT_HASH` | 32 bytes | Required. Merkle root of the file, section 3.3.3. |

`FILE_NAME` is the final component of the sender's path, never a path. It MUST be
valid UTF-8 and MUST NOT be `.` or `..`, nor contain `/`, `\`, or a control character
(U+0000–U+001F, U+007F). A name that breaks these rules is a malformed TLV list
(fatal). A valid name can still be unsafe on the receiver's system; section 3.3.6
says how the receiver maps it to a local file name.

`chunk_count = ceil(FILE_SIZE / CHUNK_SIZE)`. Chunk `i` covers bytes
`[i * CHUNK_SIZE, min((i + 1) * CHUNK_SIZE, FILE_SIZE))`; every chunk is full
except possibly the last.

The receiver decides in this order:

1. A `TRANSFER_ID` already used by another open transfer from this peer: fatal. One
   that matches a stored record from this peer: section 3.3.7 applies instead of the
   steps below.
2. Over a per-peer quota (section 6.6): `TRANSFER_REJECT` with `TRANSFER_LIMIT`.
3. `FILE_SIZE` above the receiver's maximum: `TRANSFER_REJECT` with `FILE_TOO_LARGE`.
   Receivers MUST have a maximum; the default is `MAX_FILE_SIZE` (64 GiB).
4. `FILE_SIZE` plus a margin above the free space in the download directory:
   `TRANSFER_REJECT` with `INSUFFICIENT_SPACE`.
5. Otherwise the offer is shown to the user, who accepts or rejects it
   (`TRANSFER_DECLINED`). Without a decision within `OFFER_TIMEOUT` (300 s) the
   receiver rejects it with `TRANSFER_TIMEOUT`.

Steps 1–4 happen before the user is asked and before anything is written to disk.
An accepted offer that would exceed the limit on concurrent transfers stays queued
until a transfer ends; `TRANSFER_ACCEPT` is sent then.

#### 3.3.3 Hashing

Chunks are hashed with BLAKE3 (32-byte output) into a Merkle tree, with the leaf and
node prefixes of RFC 6962 so that a leaf can never be confused with an inner node:

```
leaf(i)       = BLAKE3(0x00 || chunk i)
MTH([])       = BLAKE3("")                        (empty file)
MTH([l])      = l
MTH(L[0..n))  = BLAKE3(0x01 || MTH(L[0..k)) || MTH(L[k..n)))
                where k is the largest power of two smaller than n
ROOT_HASH     = MTH(leaf(0), ..., leaf(chunk_count - 1))
```

`ROOT_HASH` travels in the encrypted, authenticated offer, so it is as trustworthy
as the paired peer; the tree alone proves nothing about who made it.

After `TRANSFER_ACCEPT`, the sender sends the leaf hashes in order in `HASH_LIST`
frames, without waiting for requests:

- `first_index` MUST equal the number of leaf hashes sent so far on this transfer.
- Each frame carries `n` hashes, `1 <= n <= 2 047` (at most 65 508 bytes of
  plaintext), and the total MUST NOT exceed `chunk_count`.
- The receiver keeps them, and once it has all `chunk_count` hashes computes the
  root. If it differs from `ROOT_HASH`, it cancels with `HASH_MISMATCH`.
- An empty file has no `HASH_LIST` frames; its list is complete at acceptance.

The receiver sends no `CHUNK_REQUEST` before the root has been verified.

#### 3.3.4 Chunks

- The receiver requests chunks with `CHUNK_REQUEST`, in any order, with at most
  `MAX_INFLIGHT_CHUNKS` (8) outstanding per transfer. A request is outstanding until
  its chunk has been completely received.
- The sender MUST treat as fatal (`PROTOCOL_ERROR`): an `index` not below
  `chunk_count`; a request for a chunk that is outstanding or already acknowledged;
  a 9th outstanding request (counting requests it has not finished sending); more
  than `CHUNK_RETRY_LIMIT` repeat requests for one chunk.
- The sender answers requests in the order received. A chunk travels as consecutive
  `CHUNK_DATA` frames on its stream, with no other chunk of the same transfer in
  between. `offset` is the position of `data` inside the chunk: `0` in the first
  frame, then the end of the previous frame. Every frame carries at least one byte,
  and at most `MAX_CHUNK_DATA` (65 511) bytes. The chunk is complete when
  `offset + len(data)` equals its length.
- The receiver MUST treat as fatal: `CHUNK_DATA` for a chunk that is not the
  oldest outstanding request, an `offset` other than the expected one, empty `data`,
  or data past the chunk's length. Data is never buffered beyond the chunk being
  received.
- A complete chunk is hashed. If `leaf(i)` matches, the receiver writes it and sends
  `CHUNK_ACK`. If not, it discards the chunk and MAY request it again, up to
  `CHUNK_RETRY_LIMIT` (2) times; after that it cancels with `HASH_MISMATCH`.
- The sender re-hashes every chunk it reads from disk before sending it. If the hash
  no longer matches its leaf hash, the file changed after the offer: it cancels with
  `SOURCE_CHANGED` instead of sending the chunk.
- `CHUNK_ACK` for a chunk that was not completely sent, or acknowledged twice, is
  fatal.

Because a peer can only have requested chunks in flight, a receiver bounds its memory
per transfer to one chunk being received, and a sender to one chunk being sent plus
the queue of at most 8 requests.

#### 3.3.5 End of a transfer

- When every chunk is acknowledged, the receiver finishes the file (section 3.3.6)
  and sends `TRANSFER_COMPLETE`. If finishing fails, it cancels with `IO_ERROR`
  instead.
- `TRANSFER_COMPLETE` before every chunk has been acknowledged is fatal, except as
  the answer to a repeated offer (section 3.3.7).
- `TRANSFER_CANCEL` and `TRANSFER_REJECT` carry a reason from section 7.3. A reason
  not listed there is shown as `CANCELLED`, not treated as an error.
- A transfer ends when `TRANSFER_REJECT`, `TRANSFER_CANCEL` or `TRANSFER_COMPLETE` is
  sent or received. A side that receives one sends nothing more on that stream.
  Frames that arrive for a stream after it ended locally (they were in flight) are
  discarded.
- Either side cancels with `TRANSFER_TIMEOUT` when it has been waiting
  `TRANSFER_STALL_TIMEOUT` (60 s) for the next frame of an accepted transfer, so a
  stalled peer does not hold a transfer slot forever.
- The sender SHOULD cancel an offer that has had no answer after `OFFER_TIMEOUT`
  plus 30 s.

#### 3.3.6 Writing received files

These rules are local, but they protect the receiver (threat model F1, F2, F4, F8)
and are MUST unless marked otherwise:

- Files are written only inside the download directory chosen by the user. Each is
  first written to a temporary file there, created exclusively (never opening an
  existing file), readable only by the user, and named so that it cannot clash with
  a final name (for example `.2link-<TRANSFER_ID hex>.part`).
- On cancellation or rejection the temporary file is deleted. When the transfer is
  interrupted (section 3.3.7) it is kept for at most `PARTIAL_LIFETIME`, or deleted
  at once if the transfer cannot be resumed.
- When the last chunk is acknowledged, the receiver SHOULD flush the file to disk,
  then renames it to its final name without replacing any existing file.
- The final name comes from `FILE_NAME`: characters the local file system does not
  allow (on Windows `< > : " | ? *`) become `_`; trailing dots and spaces are
  removed; a name equal to a reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
  `COM1`–`COM9`, `LPT1`–`LPT9`, with or without an extension, any case) gets a `_`
  prefix; a name left empty becomes `file`; a name longer than the file system
  allows is shortened, keeping the extension. Receivers apply the Windows rules on
  every platform, so a name means the same file on both.
- If that name exists, ` (1)`, ` (2)`, ... is inserted before the extension until it
  does not. An existing file is never overwritten.
- The final file has no execute permission (on POSIX, mode `0666` masked by the
  umask). On Windows the receiver SHOULD attach a `Zone.Identifier` stream with
  `ZoneId=3`.
- The receiver never opens, previews or executes the file.

#### 3.3.7 Resuming a transfer

A transfer is **interrupted** when it is accepted but not ended, and its bulk
connection closes for any reason, or either program exits or crashes. It is
**resumable** if both peers announced the `TRANSFER_RESUME` feature bit (section 4.3).
An explicit cancel, an error or a timeout of section 3.3.5 ends a transfer for good.
A program that exits therefore closes the connection without sending
`TRANSFER_CANCEL` for resumable transfers.

**What each side stores.** Both keep a record per resumable transfer, for the peer's
`device_id`, readable only by the user and outside the download directory:

| Side | Record |
|------|--------|
| Receiver | `TRANSFER_ID`, `FILE_NAME`, `FILE_SIZE`, `ROOT_HASH`, download directory, state (accepted or completed), time of the last activity |
| Sender | `TRANSFER_ID`, `FILE_NAME`, `FILE_SIZE`, `ROOT_HASH`, path of the source file, time of the last activity |

The receiver writes its record when the user accepts, the sender when it receives
`TRANSFER_ACCEPT`. Which chunks are present is deliberately not stored: the receiver
finds out by hashing the partial file, so a crash between writing a chunk and
recording it, or a change made to the file meanwhile, cannot mislead it.

A record, with its partial file, is deleted when the transfer ends, when the user
cancels it or removes the peer, and `PARTIAL_LIFETIME` (24 h) after its last activity.
A receiver keeps the record of a *completed* transfer, without any file, for the same
time. At most `MAX_RESUMABLE` (16) accepted transfers per peer have a record on the
receiver; further ones work but cannot be resumed.

**Flow.** Once a primary connection to the peer is established again, the sender
resumes without asking its user. It opens or requests a bulk connection (section 6.4)
and repeats the offer:

```
sender                                   receiver
  | TRANSFER_OFFER (same TRANSFER_ID) ---->|  record found: user is not asked
  |<---------------------- TRANSFER_ACCEPT |
  | HASH_LIST ... ------------------------>|  checks root, hashes the partial file
  |<------------------ TRANSFER_RESUME 0   |  chunks 0..4095 it already has
  |<------------------ TRANSFER_RESUME ... |  until every chunk is covered
  |<--------------------- CHUNK_REQUEST i  |  only missing chunks, then as usual
```

Sender:

- The offer uses a new stream ID, and the same `TRANSFER_ID`, `FILE_NAME`,
  `FILE_SIZE` and `ROOT_HASH`. A sender that no longer has the leaf hashes (it
  restarted) hashes the source file again first. If the root differs, the file
  changed: it deletes the record, tells the user and does not offer it.
- It does not time out a repeated offer itself (section 3.3.5): the answer may wait
  for a free slot (section 6.6), and a receiver that asks its user rejects the offer
  after `OFFER_TIMEOUT`.

Receiver, when `TRANSFER_ID` matches a record for this `device_id`:

- If `FILE_NAME`, `FILE_SIZE` or `ROOT_HASH` differs from the record: fatal. The
  user's consent covers exactly the file that was offered.
- Record *completed*: it answers `TRANSFER_COMPLETE` at once. The sender missed the
  first one. This is the only answer other than `TRANSFER_ACCEPT` and
  `TRANSFER_REJECT` a sender may get to an offer, and only to a repeated one.
- Record *accepted*: it applies step 4 of section 3.3.2 to the bytes still to be
  written, then sends `TRANSFER_ACCEPT` as soon as a slot is free.

An offer whose `TRANSFER_ID` matches no record (it expired or was deleted) is an
ordinary new offer, and the user is asked.

**Checking the partial file.** The receiver opens the temporary file without
following symbolic links and checks that it is a regular file; if it is missing or
cannot be used, it starts a new one. After the root of the hash list is verified, it
hashes every chunk present in the file and compares it with its leaf. Only matching
chunks count as present; all others are requested again.

**`TRANSFER_RESUME`** reports the result:

- `n = min(RESUME_SPAN, chunk_count - first_index)`, with `RESUME_SPAN` = 4 096
  chunks (1 GiB). The bitmap has exactly `ceil(n / 8)` bytes. Bit `i % 8` (least
  significant first) of byte `i / 8` is `1` if chunk `first_index + i` is present.
  Unused bits of the last byte MUST be `0`.
- `first_index` MUST equal the number of chunks covered so far, and be below
  `chunk_count`.
- Frames are sent as checking proceeds. Each counts as progress for
  `TRANSFER_STALL_TIMEOUT`, so checking a large file does not time out.
- It is optional: a receiver with no usable partial data goes straight to
  `CHUNK_REQUEST`. After the first `TRANSFER_RESUME`, every chunk MUST be covered
  before the first `CHUNK_REQUEST`.
- The sender treats a chunk marked present as acknowledged. If all are present, the
  receiver continues with section 3.3.5.
- The sender MUST treat as fatal: a frame that breaks these rules, one on a transfer
  that is not a repeated offer, one before it has sent the whole hash list, one after
  a `CHUNK_REQUEST`, and one from a peer without the feature bit.

## 4. Identity, handshake and pairing

### 4.1 Device identity

- Each installation generates one persistent Curve25519 static key pair. The private
  key MUST stay on the device and MUST NOT be readable by other users of it: on
  Windows it is encrypted with DPAPI for the current user; on Linux, in V1, it is
  kept in a file only its owner can read (`0600`, like an SSH key). A Secret Service
  (libsecret) backend may replace the Linux file later.
- `device_id = BLAKE2b-256(static_public_key)` (32 bytes). A changed key gives a
  changed `device_id`.
- The full 32-byte `device_id` is the device's identity. Storage, lookups,
  comparisons and tie-breaks (section 6.4) MUST use all 32 bytes.
- Display form: the first 8 bytes of `device_id` as lowercase hex in four groups of
  four characters, e.g. `3fa1-09bc-77de-0142`. It is only a short label for people
  and logs; it MUST NOT be used to identify, look up or trust a device.

### 4.2 Handshake framing

Noise messages travel in `HANDSHAKE` frames on stream 0, one Noise message per
frame. `seq` is `0, 1, 2` for successive handshake frames in the connection,
counted across both directions. The payload is:

```
kind: u8 | noise_message: [length - 1] u8
```

| `kind` | Meaning | Noise pattern |
|--------|---------|---------------|
| `0x01` | `PAIR` | `Noise_XX_25519_ChaChaPoly_BLAKE2b` |
| `0x02` | `RECONNECT` | `Noise_IK_25519_ChaChaPoly_BLAKE2b` |

Every `HANDSHAKE` frame in a connection MUST carry the same `kind`.

The cipher suite (Curve25519, ChaCha20-Poly1305, BLAKE2b) is fixed for protocol
version `1`. The proof-of-concept matched it byte for byte against the Cacophony
reference vectors for both patterns.

**Prologue.** Both patterns use the prologue `"2LINK/1"` (7 ASCII bytes). A peer
using a different prologue fails the handshake.

### 4.3 Handshake payloads

The Noise payloads that are encrypted (XX messages 2 and 3, IK messages 1 and 2)
carry a TLV list. XX message 1 carries an empty payload.

```
tag: u8 | len: u16 | value: [len] u8     (repeated)
```

| Tag | Name | Value | Rule |
|-----|------|-------|------|
| `0x01` | `DEVICE_NAME` | UTF-8, 1..64 bytes | Required |
| `0x02` | `ROLE` | u8: `0` primary, `1` bulk | Required |
| `0x03` | `FEATURES` | u32 bitmask | Optional; absent means `0` |
| `0x04` | `TCP_PORT` | u16, not `0` | Optional (v0.2): the port on which the device accepts connections. Informational since v0.2.1 (the bulk connection reuses the primary's address) |

`FEATURES` bits. Unknown bits MUST be ignored.

| Bit | Name | Meaning |
|-----|------|---------|
| `0x00000001` | `FILE_TRANSFER` | The device implements file transfer (section 3.3). |
| `0x00000002` | `TRANSFER_RESUME` | The device resumes interrupted transfers (section 3.3.7, v0.3). Only valid together with `FILE_TRANSFER`; ignored without it. |

A peer MUST send the same `FEATURES` on its primary and its bulk connection.

**Criticality.** The high bit of the tag (`0x80`) marks a **critical** field:

| Tag range | Kind | Unknown to the receiver |
|-----------|------|-------------------------|
| `0x00`–`0x7F` | Optional | MUST be ignored |
| `0x80`–`0xFF` | Critical | Fatal: the receiver MUST reject the whole TLV list |

All v0.1 tags are below `0x80`. A later version that adds a field a peer must not
silently skip (for example one that changes security behaviour) gives it a tag in
`0x80`–`0xFF`.

- A duplicate tag (known or unknown), a missing required tag, or a malformed value
  is fatal.
- `ROLE = bulk` is only valid with `kind = RECONNECT` (section 6.4).

### 4.4 First pairing: Noise XX

```
-> e
<- e, ee, s, es       payload: TLV (responder identity)
-> s, se              payload: TLV (initiator identity)
```

After message 3 both sides have the authenticated remote static key and the
handshake hash `h`. The connection enters `AWAIT_CONFIRM` (section 6).

### 4.5 Short authentication string (SAS)

```
d   = BLAKE2b-256("2link sas v1" || h)
n   = (first 5 bytes of d as big-endian u40) mod 1 000 000
SAS = n as 6 decimal digits, zero-padded, shown as "123 456"
```

- Both devices display the SAS. Each user compares the two screens and confirms or
  rejects on their own device.
- Confirming sends `PAIR_CONFIRM`. Rejecting sends `PAIR_REJECT` with code
  `PAIRING_REJECTED`, then `CLOSE`.
- Pairing succeeds only when a side has both confirmed locally **and** received the
  peer's `PAIR_CONFIRM`. Then each side stores the peer record (section 4.7).
- No frame other than `PAIR_CONFIRM`, `PAIR_REJECT`, `PING`, `PONG` and `CLOSE` is
  allowed before pairing succeeds.
- The 40-bit reduction keeps the modulo bias below 2^-20.

The SAS is a verification code, not a password. A man-in-the-middle must run two
separate handshakes, which produce two different codes, so the mismatch is visible.
An attacker gets one guess (about 2^-20) per pairing attempt.

### 4.6 Pairing window and limits

**Pairing window.**

- A device accepts incoming `PAIR` handshakes only while its user has explicitly
  opened a local pairing window (for example `2link pair --listen`).
- The window closes after `PAIR_WINDOW` (5 min), after one successful pairing, or
  when the user closes it, whichever comes first.
- Outside the window, a `PAIR` handshake is refused: the TCP connection is closed
  after the first `HANDSHAKE` frame, with no reply. `RECONNECT` from trusted peers
  is not affected.
- Starting an outgoing pairing is always an explicit user action, never automatic
  (for example, never triggered by discovery).

**Bounded concurrency.**

- At most one pairing per device is in `AWAIT_CONFIRM` at a time.
- At most `MAX_PAIR_HANDSHAKES` (4) `PAIR` connections are in `HANDSHAKING` at a
  time. Further `PAIR` connections are closed without a reply.
- Each attempt uses a fresh XX handshake; a SAS is never reused.
- The user must decide within `PAIR_TIMEOUT` (120 s) or the attempt fails with
  `PAIRING_TIMEOUT`.

**Per-source rate limiting.**

- The source of an attempt is the remote IP address.
- An attempt fails if the SAS is rejected, the decision times out, the handshake
  fails, or the connection closes before pairing succeeds.
- After `PAIR_FAIL_LIMIT` (3) failed attempts from one source within
  `PAIR_FAIL_PERIOD` (10 min), new `PAIR` attempts from that source are refused for
  `PAIR_BLOCK` (10 min) (`RATE_LIMITED`, local).
- The limiter state is bounded to `PAIR_SOURCE_TABLE` (256) sources; the
  least recently seen entry is evicted first.
- There is no global lockout: failures from one source never block pairing from
  another.

### 4.7 Trust store

After successful pairing each side stores, per peer:

| Field | Content |
|-------|---------|
| `device_id` | 32 bytes |
| `name` | From `DEVICE_NAME` |
| `static_public_key` | 32 bytes, pinned |
| `first_paired_at` | UTC timestamp |
| `trust` | `verified` |

### 4.8 Reconnection: Noise IK

```
<- s                  (pre-known: the pinned responder key)
...
-> e, es, s, ss       payload: TLV (initiator identity)
<- e, ee, se          payload: TLV (responder identity)
```

- The initiator only uses `RECONNECT` with a peer in its trust store.
- The responder MUST look up the initiator's static key in its trust store. If the
  key is absent it closes with `UNKNOWN_PEER`.
- Because `device_id` is derived from the static key, a peer whose key changed shows
  up as an **unknown device**, never as a known one with a new key. Trust MUST NOT
  carry over. If an unknown device announces the same name as a trusted peer, the
  implementation SHOULD warn of a possible identity change (`IDENTITY_CHANGED`,
  local only). The new key is trusted only after the user explicitly re-pairs with
  XX, which replaces the old record.
- If the responder's key changed, IK fails cryptographically on the responder, which
  closes the TCP connection. The initiator reports a handshake failure.
- There is no automatic fallback from IK to XX.
- **Key confirmation.** IK message 1 can be replayed: the responder accepts it and
  completes the handshake, although the replayer cannot derive the session keys.
  Therefore:
  - the initiator, as soon as it has processed message 2, enters `ESTABLISHED` and
    sends `PING` (encrypted, `seq` 0);
  - the responder, after sending message 2, stays in `HANDSHAKING`. It enters
    `ESTABLISHED` only when the first encrypted frame from the initiator decrypts.
    Any other input, or `HANDSHAKE_TIMEOUT`, closes the TCP connection without
    sending a frame. Nothing the responder learned (the peer's identity, its `ROLE`)
    takes effect before then, so a replay cannot displace an existing connection
    (section 6.4).
- On success the connection enters `ESTABLISHED` with no user interaction.

## 5. Session layer

### 5.1 Session keys

When the handshake completes, Noise `Split()` gives two CipherStates:

| CipherState | Direction |
|-------------|-----------|
| `c1` | initiator → responder |
| `c2` | responder → initiator |

Each side encrypts with its sending CipherState and decrypts with its receiving one.
Keys are never reused across directions or connections.

The Noise implementation (the Noise library plus 2Link's own shim) MUST provide
the standard CipherState operations `EncryptWithAd`, `DecryptWithAd` and `Rekey`,
and expose the remote static key and the handshake hash. Explicit nonce control
(`SetNonce`) is **not** required.

`Rekey` MUST follow the Noise definition exactly:
`REKEY(k) = first 32 bytes of ENCRYPT(k, 2^64-1, "", zeros[32])`, leaving the
counter `n` unchanged (section 5.4).

### 5.2 Frame encryption

Every frame except `HANDSHAKE` is encrypted with ChaCha20-Poly1305:

```
nonce      = the CipherState's internal counter n (standard Noise behaviour)
ad         = the 28-byte frame header, as sent
payload    = ciphertext || tag (16 bytes)
length     = plaintext_length + 16
```

- 2Link never chooses nonces itself. Each `EncryptWithAd` / `DecryptWithAd`
  advances the CipherState counter by exactly one.
- The sender sets `seq` to the counter value of its sending CipherState, i.e. the
  number of encrypted frames it has already sent on this connection. Because TCP
  delivers in order, the receiver's counter equals `seq` of the next valid frame.

- The header, including `length`, is authenticated as associated data, so any change
  to `type`, `stream_id`, `conn_id`, `seq` or `length` makes decryption fail.
- The sender sets `length` before encrypting.
- A decryption failure is fatal (`DECRYPT_FAILED`). The plaintext MUST NOT be used.

### 5.3 Sequence numbers and replay protection

- `seq` of encrypted frames starts at `0` in each direction and increases by exactly
  `1` per frame, mirroring the CipherState counter. It is independent of the
  handshake frame counter.
- Over TCP the receiver MUST check `seq == expected_seq` (its receiving counter)
  **before** decrypting. A duplicate, gap or reordering is fatal
  (`REPLAY_DETECTED`). A frame that slipped past this check would still fail
  decryption, because its nonce would not match.
- Counter value `2^64 - 1` is reserved by Noise; a connection MUST close before
  reaching it.
- V2 (UDP) cannot rely on an implicit in-order counter. It will need explicit
  per-frame nonces and a sliding replay window (section 10).

### 5.4 Rekeying

- A sender MUST rekey its sending direction after `REKEY_FRAMES` (2^24) frames or
  `REKEY_INTERVAL` (1 hour) under one key, whichever comes first. It MAY rekey earlier.
- To rekey, the sender sends `REKEY` (encrypted with the current key), then applies
  Noise `Rekey()` to its sending CipherState. Frames after `REKEY` use the new key.
- On decrypting `REKEY`, the receiver applies `Rekey()` to its receiving CipherState.
- `seq` keeps counting across rekeys and does not reset. Noise `Rekey()` changes the
  key but leaves the counter unchanged, so `seq` and the counter stay equal.
- Each direction rekeys independently.

## 6. Connection state machine

### 6.1 States

| State | Meaning |
|-------|---------|
| `CONNECTING` | TCP connect in progress (initiator only) |
| `HANDSHAKING` | Exchanging `HANDSHAKE` frames |
| `AWAIT_CONFIRM` | XX done; waiting for both users to confirm the SAS |
| `ESTABLISHED` | Authenticated and trusted; application traffic allowed |
| `CLOSING` | `CLOSE` sent or received; draining |
| `CLOSED` | Terminal |

### 6.2 Transitions

| From | Event | To |
|------|-------|----|
| `CONNECTING` | TCP connected | `HANDSHAKING` |
| `CONNECTING` | TCP failure or timeout | `CLOSED` |
| (responder) | TCP accepted | `HANDSHAKING` |
| `HANDSHAKING` | XX complete | `AWAIT_CONFIRM` |
| `HANDSHAKING` | IK complete (initiator; sends `PING`) | `ESTABLISHED` |
| `HANDSHAKING` | First encrypted frame from the initiator decrypts (IK responder, section 4.8) | `ESTABLISHED` |
| `HANDSHAKING` | Handshake error or `HANDSHAKE_TIMEOUT` | `CLOSED` (TCP close, no frame) |
| `AWAIT_CONFIRM` | Local confirm and `PAIR_CONFIRM` received | `ESTABLISHED` (peer stored) |
| `AWAIT_CONFIRM` | Local reject, `PAIR_REJECT` received, or `PAIR_TIMEOUT` | `CLOSING` |
| `ESTABLISHED` | Local close or fatal error | `CLOSING` (send `CLOSE`) |
| any keyed state | `CLOSE` received | `CLOSED` |
| `CLOSING` | `CLOSE` sent and flushed, or 1 s elapsed | `CLOSED` |
| any | TCP connection lost | `CLOSED` |

### 6.3 Frames allowed per state

| State | Allowed received types |
|-------|------------------------|
| `HANDSHAKING` | `HANDSHAKE` |
| `AWAIT_CONFIRM` | `PAIR_CONFIRM`, `PAIR_REJECT`, `PING`, `PONG`, `CLOSE` |
| `ESTABLISHED` | All types except `HANDSHAKE`, `PAIR_CONFIRM`, `PAIR_REJECT`, subject to section 6.4 |
| `CLOSING` | `CLOSE` (others are discarded) |

Any other frame is fatal (`PROTOCOL_ERROR`).

### 6.4 Primary and bulk connections

V1 uses up to two TCP connections per paired peer:

| | Primary | Bulk |
|-|---------|------|
| Handshake | XX (pairing) or IK | IK only |
| `ROLE` | `0` | `1` |
| Streams | 0 (control), 1 (messaging) | 0 (`PING`, `PONG`, `REKEY`, `CLOSE` only), transfer streams |
| Opened | First | Only while a primary connection to the same `device_id` is `ESTABLISHED`; only by that primary connection's initiator, when either side has a file to offer (section 3.3.1) |

- Each connection runs its own handshake and has its own keys and `conn_id`.
- The initiator's `ROLE` decides the connection role. The responder sends the same
  `ROLE` value back; an initiator that receives a different value MUST close the
  connection (handshake failure, no frame sent).
- A bulk connection without an established primary to the same peer is closed.
- At most one primary and one bulk connection per peer. If both peers dial at once,
  the connection whose initiator has the lexicographically lower `device_id` is
  kept; the other is closed with `DUPLICATE_CONNECTION`.
- Closing the primary connection closes the bulk connection.
- Only the initiator of the primary connection opens the bulk connection, to the
  same address and port the primary connection was made to: that address is known
  to be reachable. The responder of the primary connection that needs a bulk
  connection sends `BULK_REQUEST` on the primary connection's stream 0 instead, and
  waits up to `BULK_REQUEST_TIMEOUT` for it. On `BULK_REQUEST`, the initiator opens
  the bulk connection unless one is established or being opened.
- `BULK_REQUEST` is valid only on a primary connection, only from its responder,
  and only to a peer that announced `FILE_TRANSFER` (section 4.3); otherwise it is
  fatal (`PROTOCOL_ERROR`). A bulk connection whose initiator is not the initiator
  of the primary connection is closed with `PROTOCOL_ERROR`.
- Because one device opens it, a bulk connection is never duplicated by both
  devices dialing at once; the tie-break above applies to primary connections. A
  bulk connection opened again by the same device (after the first was lost)
  replaces the older one, as for primaries.

### 6.5 Timers

| Timer | Value | Effect |
|-------|-------|--------|
| `CONNECT_TIMEOUT` | 5 s | TCP connect fails |
| `HANDSHAKE_TIMEOUT` | 10 s | Handshake fails |
| `PAIR_TIMEOUT` | 120 s | Pairing fails (`PAIRING_TIMEOUT`) |
| `PAIR_WINDOW` | 5 min | Local pairing window closes (section 4.6) |
| `KEEPALIVE_INTERVAL` | 15 s | Send `PING` after this long without sending |
| `IDLE_TIMEOUT` | 45 s | Close (`TIMEOUT`) after this long without receiving |
| `CLOSE_LINGER` | 1 s | Maximum drain time in `CLOSING` |
| `OFFER_TIMEOUT` | 300 s | Unanswered offer rejected (`TRANSFER_TIMEOUT`), section 3.3.2 |
| `TRANSFER_STALL_TIMEOUT` | 60 s | Accepted transfer with no progress cancelled (`TRANSFER_TIMEOUT`), section 3.3.5 |
| `BULK_REQUEST_TIMEOUT` | 15 s | Files waiting for a requested bulk connection fail; resumable transfers stay interrupted (section 6.4) |
| `PARTIAL_LIFETIME` | 24 h | Interrupted transfer forgotten and its partial file deleted (section 3.3.7). Measured by wall clock, also while the program is not running |

### 6.6 Per-peer resource limits

Every limit below applies **per paired peer** (`device_id`), on top of global
limits, so one peer cannot exhaust resources needed for others. The transfer limits
are final in v0.2 and count transfers the peer sends to us; the messaging values are
v0.1 defaults, finalized in the Phase 7 spec.

| Resource | Default limit | On excess |
|----------|---------------|-----------|
| Transfer offers awaiting a user decision | 8 | New offer rejected (`TRANSFER_LIMIT`) |
| Concurrent accepted transfers | 4 | Accepted offers wait for a free slot (section 3.3.2) |
| In-flight chunks per transfer (requested, not yet received) | `MAX_INFLIGHT_CHUNKS` = 8 (2 MiB) | Receiver does not request more; a 9th request is fatal at the sender |
| Unrequested `CHUNK_DATA` | 0 | Fatal (`PROTOCOL_ERROR`) |
| Resumable transfers with a record on the receiver | `MAX_RESUMABLE` = 16 | Transfer works but cannot be resumed |
| File size | `MAX_FILE_SIZE` = 64 GiB (receiver setting) | Offer rejected (`FILE_TOO_LARGE`) |
| Message size | 60 KiB (61 440 bytes) of text, so a message fits one frame with room for metadata | Fatal (`PROTOCOL_ERROR`) |
| Incoming message rate | 50 per second | Back-pressure: the receiver stops reading the socket |
| Stored offline messages for the peer | 10 000 or 64 MiB | Oldest undelivered kept; sender told to retry (Phase 7) |

Excess traffic is handled by refusing or by back-pressure, never by unbounded
buffering.

## 7. Errors

### 7.1 Reporting rules

- **Before session keys exist** (`CONNECTING`, `HANDSHAKING`) errors are never sent
  on the wire; the TCP connection is simply closed. Unauthenticated error frames
  could be forged and would give an attacker an oracle.
- **With session keys**, the side detecting the error sends an encrypted `CLOSE`
  with the error code, then closes the TCP connection. This includes receive errors
  such as `DECRYPT_FAILED` or `REPLAY_DETECTED`: the sending direction is still
  intact. The receiver of `CLOSE` does not reply.
- Codes marked *local* are only logged or shown to the user, never sent.
- A received unknown code is treated as `PROTOCOL_ERROR`.

### 7.2 Error codes

| Code | Name | Meaning |
|------|------|---------|
| `0x0000` | `NO_ERROR` | Normal close |
| `0x0001` | `PROTOCOL_ERROR` | Malformed frame, wrong state, bad field |
| `0x0002` | `UNSUPPORTED_VERSION` | `version` is not `1` (local) |
| `0x0003` | `FRAME_TOO_LARGE` | `length` over the limit |
| `0x0004` | `DECRYPT_FAILED` | AEAD authentication failed |
| `0x0005` | `REPLAY_DETECTED` | Unexpected `seq` |
| `0x0006` | `HANDSHAKE_FAILED` | Noise handshake failed (local) |
| `0x0007` | `UNKNOWN_PEER` | IK from a key not in the trust store (local) |
| `0x0008` | `IDENTITY_CHANGED` | Possible key change of a known peer (local) |
| `0x0009` | `PAIRING_REJECTED` | A user rejected the SAS |
| `0x000A` | `PAIRING_TIMEOUT` | No SAS decision in time |
| `0x000B` | `RATE_LIMITED` | Pairing attempts throttled (local) |
| `0x000C` | `TIMEOUT` | Idle timeout |
| `0x000D` | `DUPLICATE_CONNECTION` | Losing side of a simultaneous connect |
| `0x000E` | `INVALID_STREAM` | Frame type not valid on its stream or connection role |
| `0x000F` | `INTERNAL_ERROR` | Local failure |

### 7.3 Transfer reason codes

`TRANSFER_REJECT` and `TRANSFER_CANCEL` (section 3.3) end one transfer, not the
connection. Their `reason` is one of:

| Code | Name | Sent by | Meaning |
|------|------|---------|---------|
| `0x0100` | `CANCELLED` | either | The user cancelled, or the program is exiting and the transfer is not resumable |
| `0x0101` | `TRANSFER_DECLINED` | receiver | The user rejected the offer |
| `0x0102` | `TRANSFER_LIMIT` | receiver | Too many pending or active transfers from this peer |
| `0x0103` | `FILE_TOO_LARGE` | receiver | Above the receiver's maximum file size |
| `0x0104` | `INSUFFICIENT_SPACE` | receiver | Not enough free disk space |
| `0x0105` | `TRANSFER_TIMEOUT` | either | `OFFER_TIMEOUT` or `TRANSFER_STALL_TIMEOUT` expired |
| `0x0106` | `HASH_MISMATCH` | receiver | Hash list does not match `ROOT_HASH`, or a chunk failed verification too often |
| `0x0107` | `SOURCE_CHANGED` | sender | The file changed after it was offered |
| `0x0108` | `IO_ERROR` | either | Reading or writing the file failed |

`TRANSFER_REJECT` uses `TRANSFER_DECLINED`, `TRANSFER_LIMIT`, `FILE_TOO_LARGE`,
`INSUFFICIENT_SPACE`, `TRANSFER_TIMEOUT` or `IO_ERROR`. A receiver shows any other
value as `CANCELLED` (section 3.3.5). These codes never appear in `CLOSE`, and the
codes of section 7.2 never appear here.

## 8. Discovery (provisional)

Discovery finds devices; it never establishes trust. Announcements are plaintext
and unauthenticated, so anyone on the LAN can forge them.

### 8.1 Announcement

Sent by UDP to port `DISCOVERY_PORT` on startup and every 5 s, to the directed
broadcast address of every up, non-loopback IPv4 interface (for example
`192.168.1.255` on `192.168.1.20/24`). A sender with no such interface uses
`255.255.255.255`. (A limited broadcast leaves through one interface only, often a
virtual adapter, so it is not enough on hosts with several interfaces.)

```
magic: "2LNK" (4 bytes) | version: u8 = 1 | type: u8 = 0x01 (ANNOUNCE) | TLV list
```

The TLV list uses the encoding of section 4.3:

| Tag | Name | Value | Rule |
|-----|------|-------|------|
| `0x01` | `DEVICE_NAME` | UTF-8, 1..64 bytes | Required |
| `0x10` | `DEVICE_ID` | 32 bytes | Required |
| `0x11` | `STATIC_PUBLIC_KEY` | 32 bytes | Required |
| `0x12` | `TCP_PORT` | u16 | Required |
| `0x13` | `PAIRING_OPEN` | empty | Optional (v0.1.5): present while the device's pairing window is open (section 4.6) |

- The whole datagram MUST be at most 512 bytes.
- A receiver MUST drop announcements with a bad magic, version, type or TLV list
  (including an unknown critical tag, section 4.3), or where
  `DEVICE_ID != BLAKE2b-256(STATIC_PUBLIC_KEY)`.
- A device whose key is in the trust store is shown as *paired*, but is only trusted
  once an IK handshake against the pinned key succeeds.
- Every other device is shown as *unverified* until paired with XX.
- `PAIRING_OPEN` is a hint for choosing whom to pair with, and is as unauthenticated
  as the rest of the announcement. A `PAIRING_OPEN` with a non-empty value is a
  malformed TLV list. A device whose window is open SHOULD also announce when it adds
  a new device to its table, so a device that just started sees it without waiting a
  full interval.

mDNS may replace UDP broadcast in a later version.

## 9. Constants

| Name | Value |
|------|-------|
| Protocol version | `1` |
| `HEADER_SIZE` | 28 bytes |
| `MAX_PAYLOAD` | 65 535 bytes |
| `AEAD_TAG_SIZE` | 16 bytes |
| Noise prologue | `"2LINK/1"` |
| `REKEY_FRAMES` | 2^24 |
| `REKEY_INTERVAL` | 3600 s |
| `DEFAULT_TCP_PORT` | 47821 |
| `DISCOVERY_PORT` | 47820 (UDP) |
| `CHUNK_SIZE` | 262 144 bytes (256 KiB) |
| `MAX_CHUNK_DATA` | 65 511 bytes of chunk data per `CHUNK_DATA` frame |
| `MAX_INFLIGHT_CHUNKS` | 8 per transfer |
| `CHUNK_RETRY_LIMIT` | 2 repeat requests per chunk |
| `RESUME_SPAN` | 4 096 chunks per `TRANSFER_RESUME` frame |
| `MAX_RESUMABLE` | 16 transfers per peer |
| `MAX_FILE_SIZE` | 64 GiB (68 719 476 736 bytes), receiver default |
| Hash | BLAKE3, 32-byte output (section 3.3.3) |
| Timers | Section 6.5 |
| Pairing limits | Section 4.6 (`MAX_PAIR_HANDSHAKES` 4, `PAIR_FAIL_LIMIT` 3 per 10 min, `PAIR_BLOCK` 10 min, `PAIR_SOURCE_TABLE` 256) |

## 10. Open questions

- Payload formats for messaging (Phase 7).
- Flow control and priority between transfer streams on the bulk connection (Phase 4).
- Replay window, explicit per-frame nonces and connection migration for the UDP
  transport (V2).
- Longer verification codes or QR fingerprints instead of the 6-digit SAS.

## 11. Resolved for v0.1

- **Noise library (2026-11-27):** noise-c @ `cfe2541` with the libsodium backend,
  a 2Link `Rekey()` shim and a 2Link CMake build. It passes every section 4–5
  requirement on Linux (GCC, ASan/UBSan) and Windows/MSVC. Details and evidence:
  `docs/noise-poc-results.md`.
- **Frame size (v0.1.1, 2026-11-27):** v0.1 allowed encrypted frames of 512 KiB,
  but the Noise specification limits every message to 65 535 bytes and noise-c
  enforces it. The PoC did not catch this because its frames were small.
  `MAX_PAYLOAD` is now 65 535 bytes for every frame type; 256 KiB file chunks span
  several frames; the message size limit is 60 KiB.
- **Key storage on Linux (v0.1.2, 2026-11-27):** v0.1 required libsecret, but
  under WSL there is usually no Secret Service, and libsecret brings glib and
  libgcrypt. V1 stores the key in an owner-only file on Linux and keeps DPAPI on
  Windows (section 4.1, threat model L1).
- **Responder `ROLE` and `CLOSE` after receive errors (v0.1.3, 2026-11-27):** found
  while building the connection state machine. v0.1 did not say which `ROLE` an IK
  responder announces before it knows the connection's purpose; it now echoes the
  initiator's (section 6.4). Section 7.1 now says explicitly that a receive error
  does not stop the detecting side from sending `CLOSE`. No wire format changes.
- **IK key confirmation (v0.1.4, 2026-11-28):** found by the handshake-replay
  integration test (threat model H8). Replaying a recorded IK message 1 made the
  responder report the initiator as connected and, under the duplicate rule of
  section 6.4, close that peer's real connection. The responder now waits for the
  initiator's first encrypted frame, which only the holder of the session keys can
  produce (section 4.8). The frame format is unchanged; the initiator sends one
  `PING` it would have sent anyway within `KEEPALIVE_INTERVAL`.

## 12. Decided in v0.2

- **The primary's initiator opens the bulk connection (v0.2.1, 2026-12-14).** Found
  by the Phase 2 integration tests: when both devices offered a file before any
  bulk connection existed, both dialed one, transfers started on both, and the
  duplicate rule then closed one and failed its transfers. Letting one device
  dial removes the race. The primary's initiator is chosen because it has already
  reached the other device, which also matters when only one direction can
  connect (NAT, firewalls). Keeping the losing connection until its transfers
  finish was the alternative; it needs two engines per peer and still dials in
  whichever direction the first sender has.

- **Hash list after acceptance (2026-12-06).** The offer carries only the Merkle
  root, so it fits one frame for any file size. The leaf hashes follow in
  `HASH_LIST` frames (32 bytes per 256 KiB chunk, 256 KiB for a 2 GiB file), and
  each chunk is then checked against its own leaf as it arrives. The alternative,
  a Merkle proof in every chunk, needs proof generation and checking code and gives
  the receiver nothing to re-check partial files against in Phase 3.
- **RFC 6962 tree shape with BLAKE3 (2026-12-06).** Leaf and node prefixes rule out
  second-preimage tricks between levels; the split at the largest power of two
  defines the tree for any number of chunks without padding.
- **`FILE_TRANSFER` feature bit (2026-12-06).** v0.1 peers (release v0.1.0) accept a
  bulk connection but silently drop transfer frames, so an offer to them would just
  time out. They already ignore `FEATURES` values, so the bit costs nothing.
- **`TCP_PORT` in the handshake (2026-12-06).** Found while wiring transfers into
  the node: the sender opens the bulk connection, but when the peer initiated the
  primary connection the sender only knows its ephemeral source port. Discovery
  carries the listening port, but discovery can be off (`--no-discovery`). The new
  optional tag gives the port inside the authenticated handshake; v0.1 peers ignore
  it.
  Since v0.2.1 the bulk connection is opened by the primary's initiator, which
  already knows the address, so the tag is no longer needed for it.
- **No resume in Phase 2 (2026-12-06).** A lost bulk connection fails its transfers
  and deletes partial files; Phase 3 adds `TRANSFER_RESUME` and keeps them.
- **Transfer reason codes from `0x0100` (2026-12-06),** separate from connection
  error codes, so an unknown transfer reason never closes a connection.

## 13. Decided in v0.3

- **The sender repeats the offer (2026-12-16).** A resumed transfer is the normal flow
  with a known `TRANSFER_ID`, so the new connection needs no separate negotiation and
  the authenticated offer still carries the root. The receiver cannot ask for a
  resume; it waits until the sender is back.
- **No stored bitmap (2026-12-16).** The partial file is hashed again on resume in any
  case, because it may have been changed (threat model F6). A stored bitmap would be
  a second source of truth that can disagree with the file after a crash. The cost is
  reading the partial file once.
- **The hash list is sent again (2026-12-16).** It is 32 bytes per 256 KiB (0.012 % of
  the file) and is checked against the root, so the receiver does not have to store
  it or trust a stored copy.
- **Completed transfers are remembered (2026-12-16).** If the connection drops between
  the receiver's rename and the sender reading `TRANSFER_COMPLETE`, the sender repeats
  the offer. Without the record, the user would be asked about a file they already
  have.
