# Native 1.9 date fields and clock boundaries

This registry separates the eight-byte wire/storage form from the clock and
catalogue values that feed it. It answers the original
[GAP-020 question](../../gap-analysis.md#gap-020) to the extent supported by
retained server source and controlled [native](../glossary.md#native) captures.
A fixed year word is a format marker in these producers; it is **not** the
timestamp's calendar year. No inbound field in this registry is shown to accept
an arbitrary eight-byte date and convert it into a native calendar time.

This document belongs to the [Hotline 1.9 wire protocol](README.md) set; the
[glossary](../glossary.md) defines the terms it uses.

## Byte grammar, units and range

The published specification assigns the same eight-byte layout to file dates
208 and 209 (page 35), the packed article-list timestamp (page 37) and the
article date 330 (page 38). It labels the three parts year, milliseconds and
seconds. Those field descriptions give neither a timezone nor a rule for adding
an offset. [Hotsprings Hotline Network Protocol 1.9][hotsprings-dates].

The retained [builder `10058070`][file-builder] writes exactly eight bytes:

| Offset | Width | Source-derived output                                                  |
| -----: | ----: | ---------------------------------------------------------------------- |
| 0      | BE16  | `0770`, decimal 1904, regardless of the supplied timestamp             |
| 2      | BE16  | `0000`; the labelled millisecond slot is not populated by this builder |
| 4      | BE32  | The supplied native catalogue timestamp word, copied unchanged         |

_Table 1: Byte layout of the eight-byte date form that the retained builder
writes._

[Apple's `GetDateTime` reference][apple-time] defines its 32-bit word as
**seconds elapsed since midnight, 1 January 1904**.
[Apple's File Manager reference][apple-file] assigns the same seconds unit and
epoch to the native catalogue creation/modification words returned by
`PBGetCatInfo`. The server copies these words into the eight-byte form; it does
not divide by a year or subtract a UNIX epoch. The raw seconds slot can
represent `00000000` through `ffffffff` (0 through 4,294,967,295 as an unsigned
bit pattern), at one-second granularity. If treated as a continuous 32-bit
count, its **mathematical** next value after `ffffffff` is zero modulo `2^32`.
This is not a measured native rollover, calendar year 2040 response, or
successful year/millisecond input case. The builder emits no fractional
precision.

No timezone identifier or offset is present in these eight bytes. Apple's
[date/time utilities][apple-time] and [File Manager][apple-file] establish the
nominal epoch/unit, but the retained Hotline calls neither read a timezone
setting nor apply a visible offset. The guest's clock configuration, HFS/HFS+
date interpretation, local-versus-GMT conversion and display timezone were not
controlled together in a native fixture. Do not label the copied seconds as
verified UTC, local time, UNIX time, or milliseconds. Two raw values can be
compared as words within one clock/catalogue context; cross-host absolute-time
comparison needs a separately measured timezone basis.

## Producer and consumer registry

| Context                                                                   | Producer to wire/storage                                                                                                                                                                                                                                                                         | Receiver, copy or effect                                                                                                                                                                                                           | Evidence boundary                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| File-info reply to request **206**, fields **208/209**                    | `1002c910` calls `PBGetCatInfo` and applies `10058070` to the two catalogue timestamp words. `10016ba0` emits both eight-byte values via `100568b0`. The protocol labels these creation and modification respectively.                                                                           | Client receives opaque 8-byte field values. File alias replies can use resolved target dates; fields may be omitted by the target-kind branch.                                                                                     | [206 handler][file-info], [catalogue helper][file-catalogue], [captured file-info variants](../files-and-transfers/filesystem-and-board-contracts.md#file-info-presence-and-values). No general client date decoder is proved.                                                                           |
| Ordinary download **FILP/INFO** fork, offsets **52/60** inside INFO value | `1002d130` reads native file metadata, calls `10058070` for creation and modification and serializes the values inside `AMAC` INFO. These are not outer TLVs 208/209.                                                                                                                            | A downloading peer receives the INFO bytes. [Native INFO layout](../files-and-transfers/transfer-contracts.md#info-metadata-value) and selected full FILP captures preserve both forks and eight-byte dates.                       | [INFO builder][info-builder]; no peer timezone/rendering claim.                                                                                                                                                                                                                                          |
| Uploaded **FILP/INFO** offsets **52/60**                                  | Client-supplied bytes can occupy the two INFO date slots.                                                                                                                                                                                                                                        | Restoration `1002d2c0` **does not read either transmitted date**. It applies type/creator/selected flags, takes native `GetDateTime` for modification, and adds one second if that equals the current catalogue modification word. | [INFO restoration](../files-and-transfers/transfer-contracts.md#info-restoration-after-upload) and [restorer source][info-restore]. Zero dates transmitted in the selected upload led to nonzero native 206 dates; no arbitrary date-restoration rule follows.                                           |
| New article **410** stored date                                           | The network post handler `10010470` passes no explicit date to create helper `100229b0`; the helper calls `10057de0`, which calls `GetDateTime` and writes `0770 0000` plus that 32-bit word at stored article offset `0x38`. An internal non-null date argument instead copies its eight bytes. | The stored record is read by subsequent list/body builders; no field 330 in the 410 request sets its date.                                                                                                                         | [Create source][news-create], [clock wrapper][news-clock], [posting path](../news/news-contracts.md#posting-partial-effects-and-deletion). The internal supplied-date branch is not an observed wire-input path.                                                                                         |
| Article-list **371** field **321**                                        | Rebuild serializes each stored article's eight date bytes at record offset **4**; cached output retains the same bytes.                                                                                                                                                                          | Client parses 321's packed list, not an outer numeric date scalar.                                                                                                                                                                 | [List layout](../news/news-contracts.md#article-list-field-321) and [native cache/rebuild equivalence](../news/news-contracts.md#captured-category-versions-and-header-metadata). Category-list 370 fields 320/323 are separate structures; their opaque metadata are not assigned a date by this trace. |
| Article-body **400** reply field **330**                                  | Builder `10005ac0` reads the article and emits its stored eight bytes through `100568b0(..., 0x14a, ..., 8)` without a second `GetDateTime`.                                                                                                                                                     | Client receives field 330 alongside title, poster, navigation and body.                                                                                                                                                            | [Read builder][news-read] and [captured 321/400 equality](../news/news-contracts.md#captured-category-versions-and-header-metadata). Equality for those native-created articles proves shared stored bytes, not universal 330/208 time equality.                                                         |

_Table 2: Producers and consumers of the eight-byte date fields, with the
evidence for each._

The identified shx 0.1.48 download reader supplies a consumer for INFO dates.
With HFS support enabled, it takes the four bytes at offsets 56 and 64, the
seconds portion of each eight-byte date. It converts each to a big-endian Apple
header date by subtracting 3,029,529,600 modulo 2³². The year and milliseconds
at offsets 52/54 and 60/62 do not enter that calculation. This describes the
file download reader for this client profile.
[Download reader][shx-download-dates] and [conversion macro][shx-header-time].

On upload, the same shx profile reads its stored creation and modification
times and adds the offset back into the two INFO seconds slots. The upload
template sets both year words to 1904 and both millisecond words to zero.
[Upload writer][shx-upload-dates].

An isolated build of the two conversion macros produced the words below.
Converting each result back with the upload macro recovered its original input.
The word immediately before the header epoch maps to all ones, and the epoch
itself maps to zero.

| Input Mac seconds | Output header seconds |
| ----------------- | --------------------- |
| `00000000`        | `4b6d0c00`            |
| `7fffffff`        | `cb6d0bff`            |
| `80000000`        | `cb6d0c00`            |
| `b492f3ff`        | `ffffffff`            |
| `b492f400`        | `00000000`            |
| `fffffffe`        | `4b6d0bfe`            |
| `ffffffff`        | `4b6d0bff`            |

_Table 3: shx HFS macro outputs for seven input words._

The file metadata adds an exception at the header epoch. In the shx CAP
metadata reader, a zero creation or modification word triggers a fallback to
the local file's modification time. This applies to each word independently. An
offline run of the pinned CAP writer and reader fixed the local file's
modification time at Unix second 946,684,842 (header second 42). A stored pair
of `ffffffff/00000001` read back unchanged. The pairs `0/1`, `1/0` and `0/0`
read back as `42/1`, `1/42` and `42/42` respectively. Thus a wire date at
header second zero can change on a later upload even though the two conversion
macros round-trip the word. [CAP reader and fallback][shx-cap-reader] and
[offline reproduction][shx-date-replay].

Board request 103 formats a human-readable `From` line using a separate
date/time path; it does not emit one of these eight-byte date fields. GUI log
seconds and the request limiter likewise make separate `GetDateTime` calls;
[their source trace](../native-evidence/native-clock-evidence.md) cannot
calibrate a specific 206, INFO, 321 or 330 timestamp after the fact.

## What would settle conversion and rollover

The following are **future controlled fixtures**, not observed Hotline 1.9
outcomes. Each needs an exact source/runtime identity, a disposable guest,
unchanged clock settings recorded before and after, paired packet captures, and
independent stored/catalogue byte reads. Mutating a user's working image or
clock is outside this document's authority.

| Question                          | Smallest decisive comparison and stop rule                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| File epoch and field ordering     | In one disposable volume, set two owned files' catalogue creation/modification seconds to distinct known values, read them through 206 and INFO download, compare each raw BE32 word with the catalogue and each corresponding field/offset. Use values on different calendar years and second boundaries. Stop if the filesystem normalizes either input or ownership is ambiguous.                                                           |
| News 321 versus 330               | Create one owned article at a recorded guest `GetDateTime` bracket, then compare stored offset `0x38`, 371/321 record+4 and 400/330 byte-for-byte, including cached/rebuilt 321. A second creation after a recorded clock tick distinguishes copies from one constant fixture. No extra date input is inferred from the 410 request.                                                                                                           |
| Milliseconds and other year words | None of the identified ordinary network producers emits them; INFO upload ignores them. To test a _consumer_, use a separately identified peer decoder or an explicitly approved disposable stored-record fixture with `0770/0000` controls and `0771/0001` contrasts. A raw copy alone does not prove calendar interpretation. Reject any plan that silently patches the primary image or labels an unsupported input an accepted server API. |
| Signed edge and wrap              | Under a separately approved disposable clock/catalogue arrangement, compare `7fffffff`, `80000000`, `fffffffe`, `ffffffff` and the next tick for 206/INFO and native-created 321/330. Retain full eight bytes, guest date display, clock-setting and timezone receipts, stored words and output/status. If the OS refuses or normalizes a value, record that boundary rather than claim native wrap.                                           |
| Timezone                          | Repeat one ordinary-file and one article comparison in two independently recorded guest timezone configurations while holding the intended instant and catalogue words explicit. Compare raw seconds and rendered dates; a displayed hour alone cannot establish the offset used by the server. This is separate from the source-level fixed-1904 byte grammar.                                                                                |

_Table 4: Future controlled fixtures for the open date questions, with their
decisive comparisons and stop rules._

GAP-020 remains open for native timezone, nonzero millisecond/other-year
consumer behaviour and rollover. Source gives the second unit and 1904 base;
the native captures corroborate selected byte equality and ignored uploaded
dates. No mxd date-policy conclusion is made here.

[file-builder]: ../../evidence/hotline-server-1.9/queries/D-10058070.c
[file-catalogue]: ../../evidence/hotline-server-1.9/queries/D-1002c910.c
[file-info]: ../../evidence/hotline-server-1.9/queries/D-10016ba0.c
[info-builder]: ../../evidence/gap-remediation/2026-11-12/batch-04/queries/B04-D-1002d130.c
[info-restore]: ../../evidence/gap-remediation/2026-11-12/batch-13/queries/B13-D-1002d2c0.c
[news-create]: ../../evidence/gap-remediation/2026-11-12/batch-05/queries/B05-D-100229b0.c
[news-clock]: ../../evidence/gap-remediation/2026-11-12/batch-05/queries/B05-D-10057de0.c
[news-read]: ../../evidence/gap-remediation/2026-11-13/native-news-01/oracle-queries/NW-D-10005ac0.c
[apple-time]: https://leopard-adc.pepas.com/documentation/mac/OSUtilities/OSUtilities-105.html
[apple-file]: https://leopard-adc.pepas.com/documentation/Carbon/Reference/File_Manager/Reference/reference.html

[hotsprings-dates]: https://github.com/jhalter/mobius/blob/472ec3556a66530e7d2255f75ced81cbbf3a1c74/docs/HLProtocol.pages.pdf

[shx-download-dates]: https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hx_commands.c#L4326-L4336
[shx-header-time]: https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hfs.h#L13-L26

[shx-upload-dates]: https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hx_commands.c#L4452-L4468

[shx-cap-reader]: https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hfs.c#L341-L426

[shx-date-replay]: ../../evidence/gap-remediation/2026-12-04/shx-cap-dates-01/README.md
