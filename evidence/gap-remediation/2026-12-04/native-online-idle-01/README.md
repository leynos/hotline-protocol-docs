# Hotline Server 1.9 online idle observation

On 4 December 2026, one ordinary connection to a fresh private copy of the
Hotline Server 1.9 fixture logged in, appeared in its own roster and then
sent no application traffic for a planned 610 seconds. The client waited on
the socket throughout the interval. The guest, the namespace listener and
the host each had a separate packet recorder.

## Result

The login (107, ID 1) succeeded and the client received notifications 354
and 109. The successful roster reply (300, ID 2) contained the session's
display name. After 610.006452 seconds of application-level silence on the
client's monotonic clock, the same connection sent request 500 (ID 3).
The successful reply carried a zero field count. Both packet views show
the client sending the first FIN after that reply.

On the guest interface, the last roster request payload and the first
request 500 payload were 610.011416 seconds apart. The namespace capture
gives 610.011436 seconds. Neither view shows a server application payload
between the start of the idle interval and request 500. The initial guest
handshake had a TCP retransmission. After TCP reassembly each view contained
128 client bytes and 413 server bytes. The host recorder observed zero
control packets.

## Reading the observations

The application transcript contains host UTC and monotonic timestamps. The
packet rows record capture time in microseconds since the Unix epoch, TCP
flags, sequence number, direction and application payload length. Flag bits
1, 2, 4 and 16 represent FIN, SYN, RST and ACK respectively. An ACK with no
payload adds zero bytes to the application stream. The guest and namespace
views use different TCP sequence spaces.

Run the following commands from this directory with jq 1.6 or later.

```sh
jq -f replay.jq observation.json
```

The replay reads the two packet projections independently. The separate
application events identify the request and reply types. Before publication,
the full streams were reassembled from their SYN origins in each direction
and compared byte for byte. The published packet projections omit all payload
bytes, including reversible login fields. They support independent checks of
packet timing, sizes and close ordering. The original stream equality and the
roster name check are capture-time observations.

## Scope and provenance

The server ran in a fresh SheepShaver copy of the stopped fixture image. The
application was the installed file at Macintosh path `/Hotline19/HLserver19`,
catalogue ID 11183. Its data and resource forks matched the reference before
boot and after retirement. Before and after the observation, readiness checks
associated the working disk and guest capture with the emulator process and
associated the namespace and host captures with their respective recorders.
The namespace contained only its loopback interface and had no routes.

The [Mothra runtime preparation guide][runtime], [capture readiness
guide][readiness] and [packet reader][reader] identify the capture and
decoding procedures. The [earlier online control][control] issued request
500 every five seconds. This run limited client activity to the roster
request and the end-of-window liveness request.

The observed elapsed times use host clocks. This single session does not
measure a mandatory deadline, a native clock rate, which requests reset a
timer, the effect of changing preferences, or room and transfer cleanup.

[runtime]: https://github.com/leynos/mothra/blob/2278968b622eab731e4ba2be0484cedfbab73bb7/docs/network-isolated-mac-runtime.md
[readiness]: https://github.com/leynos/mothra/blob/2278968b622eab731e4ba2be0484cedfbab73bb7/docs/native-emulator-readiness.md
[reader]: https://github.com/leynos/hotline-protocol-docs/blob/44ee0e56fce90a1f549c6a1e46e5b71fa1e52c7d/scripts/pcap_tcp.py
[control]: https://github.com/leynos/hotline-protocol-docs/blob/44ee0e56fce90a1f549c6a1e46e5b71fa1e52c7d/docs/native-evidence/native-liveness-witness.md
