# Delayed-login private message settings on Hotline Server 1.9

On 4 December 2026, a sender delivered a uniquely labelled private message
to each of five successive recipient sessions on one isolated native server.
Each recipient logged in without a name or icon, received the agreement, then
supplied its name and icon in transaction 121. The optional settings bitmap
was field 113. The sender used option 1 in every transaction 108.

| Recipient's 121 field 113 | Recipient's 104 notification | Sender's 104 notification |
| ------------------------- | ---------------------------- | ------------------------- |
| Explicit 0 (first control) | Original message, option 1 | None observed |
| Absent | Original message, option 1 | None observed |
| Explicit 1 | None observed | Refusal, option 2 |
| Explicit 4 | Original message, option 1 | Supplied automatic text, option 4 |
| Explicit 0 (final control) | Original message, option 1 | None observed |

_Table 1. Notifications by recipient setting on the native fixture._

The sender received a success acknowledgement for all five requests,
including the refusal. Each session also received a successful liveness reply.
Both peers were observed for one second of silence after their liveness
replies and the send acknowledgement. A notification count of zero describes
that bounded observation. Only the option-4 recipient supplied automatic
text in field 215. The comparison covers the two-byte bitmap values shown
above and the omitted field on one fixture account.

The [observations](observations.json) contain the two participants' session
identifiers, message labels and complete hexadecimal frames for the settings
request, private message request, notifications and success replies. The
offline tests replay those frames. Comparing full streams and checking the
packet counts require the private recordings. The guest and isolated loopback captures matched in all
12 stream directions across six connections. The isolated loopback recorded
201 packets and the host loopback control recorded zero. Both recorders
reported zero kernel drops. The private guest and its disk copies were
retired after capture.

The [earlier delayed-login witness](../../2026-11-14/native-121-defaults-01/manifest.json)
records option 4 with absent and empty automatic text. The
[GAP-016 tracker](https://github.com/leynos/hotline-protocol-docs/issues/34)
records the wider field-presence work.
