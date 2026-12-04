# Reading audit snapshot links

The [revision 103 manifest][r103] and [revision 110 manifest][r110] each list
100 inputs. In each entry, `snapshot` names the captured text and `path` gives
the document's location in the source repository. Use the captured text to see
what the audit read.

To follow a relative link, open the [repository at commit 015c8258][tree],
press **t** to open the file finder, and enter the manifest's `path`. When the
source includes the citation, follow it there.

A snapshot can contain a citation that the pinned document omits. Read the
link destination from the captured text. Start at the directory containing the
manifest's `path`, follow each `../` up one directory, then open the resulting
repository path at the same commit. Keep any `#section` fragment. For a
fragment alone, use the source document itself. The manifest records uncommitted
changes at capture in `source_worktree_status`.

For example, the [captured presence defaults][presence] has source directory
`docs/presence-and-messaging/`. Its two citations beginning with
`../../evidence/` therefore start at the repository's top-level `evidence/`
directory. They lead to the [login version manifest][login] and the
[room formatting report][room].

For example, the [revision 110 board readiness snapshot][snapshot] has the
source path [docs/native-evidence/native-board-readiness-failure.md][source].
Its links lead to the [frozen corpus manifest][corpus], the
[Hotline Server 1.9 glossary entry][glossary], and the
[native evidence overview][overview].

[r103]: 2026-11-24/revision-103/manifest.json
[r110]: 2026-11-25/revision-110/manifest.json
[snapshot]: 2026-11-25/revision-110/inputs/docs/native-evidence/native-board-readiness-failure.md.txt
[tree]: https://github.com/leynos/hotline-protocol-docs/tree/015c82587d382fe298452f90a87ea4c2a51a4074
[source]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/docs/native-evidence/native-board-readiness-failure.md
[corpus]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/evidence/gap-remediation/2026-11-14/native-board-readiness-failure-01/manifest.json
[glossary]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/docs/glossary.md#hotline-server-19
[overview]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/docs/native-evidence/README.md
[presence]: 2026-11-25/revision-110/inputs/docs/presence-and-messaging/presence-defaults.md.txt
[login]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/evidence/gap-remediation/2026-11-24/login-version-presence-01/manifest.json
[room]: https://github.com/leynos/hotline-protocol-docs/blob/015c82587d382fe298452f90a87ea4c2a51a4074/evidence/gap-remediation/2026-11-13/native-rooms-01/formatting/report.json
