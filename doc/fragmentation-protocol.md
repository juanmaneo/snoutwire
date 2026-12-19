# Fragmentation protocol

## Scope

Each IP packet read from the TUN device is a **datagram**. The fragmenter cuts it
into **fragments** of random size, 128 to 256 bytes, and each fragment travels
on its own over UDP. The receiver rebuilds the datagram and writes it to TUN.

Every fragment is encrypted, protected by quasi-cyclic low-density parity-check
(QC-LDPC) coding, and tagged with fairway. None of these steps can be switched
off. Encryption lives in `snoutwire-crypto`, QC-LDPC in `snoutwire-protect`, and
the fragmenter, reassembler and fairway tag in `snoutwire-fragmenter`. This
document specifies the last crate.

## Send and receive path

The sender applies these layers in order, each wrapping the previous one:

```mermaid
flowchart LR
    RAW["TUN datagram"] --> FRAG["fragmenter: random size, head, tail, HLC stamp"]
    FRAG --> CRYPTO["crypto: XChaCha20-Poly1305, random 24-byte nonce"]
    CRYPTO --> QC["protect: QC-LDPC trailer"]
    QC --> TAG["fairway tag: 8 bytes, last layer"]
    TAG --> UDP["UDP"]
```

The receiver removes them in reverse. It checks the fairway tag first; a
damaged fragment goes to QC-LDPC repair instead of being dropped:

```mermaid
flowchart LR
    UDP2["UDP"] --> INSPECT["fairway check"]
    INSPECT -->|intact| UNPROTECT["QC-LDPC unprotect"]
    INSPECT -->|damaged| REPAIR["QC-LDPC repair"]
    UNPROTECT --> OPEN["crypto open"]
    REPAIR --> OPEN
    OPEN --> REASM["reassembler"]
    REASM --> TUN["TUN datagram"]
```

The order is `fairway(protect(crypto(fragment(RAW))))`. Because QC-LDPC sits
outside the AEAD (authenticated encryption with associated data), link damage
can be repaired before authentication. With AEAD outermost, a single flipped bit
would fail authentication and could not be repaired.

## Terms

* **Datagram**: the opaque bytes carried, 1 to `fragmenter.max_datagram` bytes
  (see [Configuration](configuration.md#fragmenter)).
* **Fragment**: one piece of a datagram, before the outer layers.
* **Size**: a fragment's length before the outer layers, random from 128 to
  256. The receiver reads it from the length of what it gets.
* **Capacity**: payload bytes one fragment can carry, `size - 40`, so 88 to 216.
* **Frame identity** (`frame_id`): 128 bits, `session << 64 | sequence`, the
  same in every fragment of a datagram.
* **Session**: a random 64-bit value chosen when the fragmenter starts.
* **Sequence**: a 64-bit per-datagram counter starting at 0.
* **Group**: the receiver's state for one `frame_id`.

## Fragment layout

A fragment is a head, a payload, padding and a tail. The tail sits at the end,
so the decoder finds it from the fragment's length alone. The head carries only
what is needed before that: magic and version. The size is never written in a
field.

```mermaid
flowchart LR
    HEAD["Head: bytes 0 to 2, magic and version"] --> PAYLOAD["Payload: bytes 3 to payload end, up to capacity bytes"]
    PAYLOAD --> PADDING["Padding: padding byte up to the tail"]
    PADDING --> FIELDS["Tail fields: 21 bytes, frame_id, index and last flag, payload length, datagram length"]
    FIELDS --> STAMP["HLC stamp: 16 bytes, big-endian"]
```

### Head (3 bytes)

| Offset | Size | Field | Value |
|--------|------|-------|-------|
| 0 | 2 | Magic | `SF` (0x53 0x46) |
| 2 | 1 | Version | 1 (`PROTOCOL_VERSION`) |

### Tail (37 bytes, the last 37 bytes of the fragment)

| Offset from tail | Size | Field | Value |
|------------------|------|-------|-------|
| 0 | 16 | Frame identity | big-endian `frame_id`, same in every fragment of the datagram |
| 16 | 2 | Index and last flag | big-endian. Bit 15 is set on the last fragment; bits 0 to 14 hold the index |
| 18 | 1 | Payload length | payload bytes in this fragment, 1 to capacity |
| 19 | 2 | Datagram length | big-endian, identical in every fragment of the datagram |
| 21 | 16 | HLC stamp | big-endian hybrid logical clock value (see [Clock](#clock)) |

The index field has 15 bits, but a datagram is limited to 1024 fragments
(`MAX_FRAGMENTS`); the decoder rejects an index of 1024 or more.

### Overhead

`OVERHEAD = 40` bytes per fragment: 3 of head and 37 of tail. Capacity is
`size - 40`: 88 bytes at size 128, 216 bytes at size 256.

## Clock

The stamp is an `Hlc` from `snoutwire-core`: a 128-bit hybrid logical clock
value, big-endian, whose physical part is the wall clock. The monotonic clock
drives only scheduling and liveness and never enters a stamp.

The encoder takes one value per fragment from the process's `SharedClock`. The
decoder observes every stamp that passes the shape checks, which moves the local
clock past it, so every later local stamp orders after it. A stamp more than 60
seconds ahead of the local wall clock, or with a physical or logical part equal
to `u64::MAX`, is rejected (`dropped_remote_clock`).

## Sizes

Fragment sizes come from Knuth's Algorithm M (The Art of Computer Programming,
volume 2, section 3.2.2), which shuffles a table of `K = 64` random values so
each output depends on the whole history of the source.

The source XORs two structurally different generators:

* the top 32 bits of a xorshift64* output, and
* the top 32 bits of a 64-bit linear congruential state.

The 64-bit seed comes from the standard library's `RandomState`, which the
operating system seeds. Tests can fix it through `Fragmenter::with_identity`.

For each fragment, with `Y` the previous output:

1. `j = floor(K * Y / 2^32)`, which is `Y >> 26` for `K = 64`;
2. the output is `V[j]`, and `V[j]` is refilled with the next source value;
3. `Y` becomes the output;
4. the size is `128 + floor(129 * Y / 2^32)`, in 128 to 256.

Step 4 is a multiplication and a shift, with no per-fragment division; tests
check it against the division form of Algorithm M.

The receiver never regenerates sizes; it reads them from fragment lengths, so
peers share no seed.

Sizes obscure lengths on the link but are not a security boundary. The source is
not cryptographic, and a passive observer who sees enough sizes can predict
later ones. Confidentiality comes from the AEAD layer.

## Encoder rules (`Fragmenter::fragment`)

Steps run in order. Any failure drops the whole datagram. The sequence number
and size stream advance only after every fallible step succeeds, so a dropped
datagram consumes neither.

1. **Input check.** Longer than `max_datagram`: `dropped_too_large`. Empty:
   `dropped_too_small`.
2. **Identity.** Take the next sequence number. The sequence stops at
   `u64::MAX`; after that: `dropped_identity_exhausted`, and the sender must
   start a new session.
3. **Plan.** Draw sizes from a copy of the size stream, one per fragment, until
   the datagram is consumed. Each fragment carries `min(remaining, size - 40)`
   payload bytes, so every fragment but the last is full. The last carries the
   remainder and is padded; its size is still random.
4. **Reserve.** Reserve one pool slot per fragment. If the pool cannot supply
   them all: `dropped_pool_exhausted`, and nothing is emitted (a partial
   datagram is useless to the receiver).
5. **Stamp.** Take one HLC value per fragment, in index order, so a datagram's
   fragments carry strictly increasing stamps. If the clock is exhausted:
   `dropped_clock_exhausted`. Stamps already taken are not rolled back, which is
   harmless because the clock only moves forward.
6. **Commit.** Advance the size stream and the sequence.
7. **Build.** Write the head, the payload, the padding byte `fragmenter.padding`
   from the end of the payload to the tail, the tail fields, and the stamp.
8. **Emit.** Emit fragments in index order. Each inherits the datagram's receive
   time and ingress.

## Decoder rules (`Reassembler::push`)

The reassembler keeps groups keyed by `frame_id`. Each group holds each
fragment's payload by index, plus the datagram length the group was opened with.
Nothing is allocated for a fragment until it passes the checks below, in order;
the first failure drops it with the metric shown.

```mermaid
flowchart TD
    A["Fragment received"] --> B{"At least 3 bytes?"}
    B -- no --> R1["dropped_too_small"]
    B -- yes --> C{"Magic SF?"}
    C -- no --> R2["dropped_bad_marker"]
    C -- yes --> D{"Version 1?"}
    D -- no --> R3["dropped_bad_version"]
    D -- yes --> E{"Length 128 to 256?"}
    E -- no --> R4["dropped_bad_size"]
    E -- yes --> G{"Payload length 1 to capacity?"}
    G -- no --> R5["dropped_bad_len"]
    G -- yes --> H{"Datagram length 1 to max_datagram?"}
    H -- no --> R6["dropped_too_small or dropped_too_large"]
    H -- yes --> I{"Index below 1024 and index + payload within datagram length?"}
    I -- no --> R4
    I -- yes --> J{"HLC stamp acceptable?"}
    J -- no --> R7["dropped_remote_clock or dropped_clock_exhausted"]
    J -- yes --> K["Admit to group"]
```

The stamp is observed before admission, so every accepted stamp moves the shared
clock, even if the fragment is then discarded as a duplicate or contradiction.
The clock records happens-before between peers; it does not confirm delivery.

### Admission to a group

A fragment either opens a group or joins one. Joining is checked for
**contradictions**, which mean fragments of two datagrams were mixed under one
identity, so the group cannot be trusted. A fragment contradicts its group if:

* its datagram length differs from the group's;
* the group already has its last fragment, and this index is above it, or this
  is a last fragment at a different index;
* this is a last fragment and a seat above its index is filled;
* its seat is filled with different bytes or a different last flag (an
  identical duplicate is silently ignored);
* seating it would push the group's payload above the datagram length.

On a contradiction the whole group is discarded; the arriving fragment and each
seated one count as `dropped_contradiction`. The arriving fragment is not seated
and does not start a new group.

### Completion

A group is complete when its last fragment is seen and its filled seats equal
the last index plus one. The payload bytes must then sum to the datagram length;
otherwise the group is discarded as a contradiction. The payloads are joined in
index order into the completing fragment's pool slot (no second slot needed),
and `Reassembler::reassembled()` is incremented.

Fragments may arrive in any order.

### Budget and eviction

Memory is bounded to at most **256 groups** and **4096 buffered fragments**.

A fragment that would open a group while 256 are open, or that arrives while
4096 fragments are buffered, first evicts the **oldest group by first
admission**. Each evicted fragment counts as `dropped_missing`. Duplicates do not
refresh a group's age and the sequence number is not used for ordering, so an
attacker cannot keep an old group alive.

The worst case is 4096 fragments of 216 payload bytes, about 885 KB.

If the group being extended is itself the oldest and the budget is full, it
evicts its own fragments, and the arriving fragment opens a new group.

Partial datagrams never time out. A group leaves only by completion, eviction
or a contradiction.

## Metrics

`FragmenterError::drop_metric` and eviction outcomes map to these metrics:

| Reason | Metric |
|--------|--------|
| Datagram over `max_datagram` | `dropped_too_large` |
| Datagram or fragment too small | `dropped_too_small` |
| Not a fragment (magic) | `dropped_bad_marker` |
| Bad index, length outside 128 to 256 | `dropped_bad_size` |
| Unsupported version | `dropped_bad_version` |
| Bad payload length | `dropped_bad_len` |
| Frame shorter than the 8-byte tag | `dropped_bad_check` |
| Fairway tag mismatch | none: the frame is counted as `damaged` and goes to QC-LDPC repair |
| Pool exhausted | `dropped_pool_exhausted` |
| Session sequence exhausted | `dropped_identity_exhausted` |
| Local clock exhausted | `dropped_clock_exhausted` |
| Remote stamp rejected | `dropped_remote_clock` |
| Contradiction | `dropped_contradiction` |
| Evicted by the budget | `dropped_missing` |

`Reassembler::reassembled()` counts rebuilt datagrams and is reported as
`frames_reassembled`. Fragments of a completed datagram are not losses. The
metrics of every node are listed in
[Monitoring](monitoring.md#drop-reasons-and-metrics).

## Fairway tag

Every fragment ends with an 8-byte fairway tag: the 64-bit keyed HighwayHash
(`fairway64`) from `fairway-hash` over all preceding bytes, written big-endian.
It is the outermost layer and covers the encrypted payload and the QC-LDPC
trailer.

The key (`FAIRWAY_KEY`) is a public wire-format constant: the 31 ASCII bytes
`Snoutwire inner check, fairway.` plus one NUL byte, read as four little-endian
64-bit words. Anyone can compute the tag, so the AEAD, not the tag,
authenticates. Receive-side routing and drops are in
[snoutwire-fragmenter](../crates/snoutwire-fragmenter/README.md#fairway-tag).

## Wire sizes

Layers added to each fragment:

| Layer | Bytes added | Source |
|-------|-------------|--------|
| Crypto header | 4 (`SW`, version, cipher id) | `snoutwire-crypto` |
| Crypto prefix | 32 (8 counter, 24 nonce) | `snoutwire-crypto` |
| AEAD tag | 16 | `snoutwire-crypto` |
| QC-LDPC trailer | 16 | `snoutwire-protect` |
| Fairway tag | 8 | `snoutwire-fragmenter` |

For a fragment of size `S` (128 to 256):

| Stage | Bytes on the wire |
|-------|-------------------|
| Fragment | S (128 to 256) |
| Sealed, with 52 bytes of crypto framing | S + 52 (180 to 308) |
| With the QC-LDPC trailer | S + 68 (196 to 324) |
| With the fairway tag | S + 76 (204 to 332) |

The QC-LDPC trailer is computed over the whole crypto output, including header,
counter and nonce.

## Sizing

Fragment counts at the default `max_datagram` of 1500 and at the 9600 limit:

| Datagram | Fragments, minimum | Fragments, maximum | Notes |
|----------|--------------------|--------------------|-------|
| 64 bytes | 1 | 1 | one fragment, size 128 to 256 |
| 1500 bytes | 7 (1500 / 216) | 18 (1500 / 88) | default maximum |
| 9600 bytes | 45 (9600 / 216) | 110 (9600 / 88) | upper limit |

The actual count depends on the sizes drawn. Assuming uniform sizes, the mean
size is about 192 bytes and mean capacity about 152, so a 1500-byte datagram
needs about 10 fragments and each fragment is about 268 bytes on the wire. Link
bytes per datagram are `sum(S + 76)`.

## Limits and what is not checked here

* The reassembler authenticates nothing; the AEAD does. Passing the fragment
  checks says nothing about authenticity until `crypto open` has accepted the
  fragment.
* Replays are rejected by the crypto layer's replay window, not here; see
  [Replay window](features.md#replay-window).
* Each fragment is sealed on its own. The reassembler only checks that fragments
  of one `frame_id` agree: datagram length, position of the last fragment,
  payload at each index, payloads fitting the datagram length, and identical
  duplicates. Mixing requires a reused session, since a `frame_id` is unique per
  datagram within one; the random 64-bit session makes reuse across process
  starts unlikely.

* The fragmenter, reassembler, heartbeat and snapshots share one `SharedClock`
  per process, giving the node one happens-before order.
* Configuration: `fragmenter.max_datagram` and `fragmenter.padding` (see
  [Configuration](configuration.md#fragmenter)). Both peers must agree on
  `max_datagram`; a datagram over the receiver's limit is dropped as too large.
  The decoder never reads padding, so peers need not agree on `padding`.
