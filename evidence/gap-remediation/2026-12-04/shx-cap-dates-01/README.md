# shx CAP date conversion and storage

These two offline checks exercise the HFS date functions from the identified
shx client. The first converts seven wire seconds words to header seconds and
back. The second holds a new local file's Unix modification time at 946684842
and writes four pairs of dates through the client's default CAP metadata
backend. It reads each pair back through the same backend. The two text files
contain the recorded outputs. Their numbers are hexadecimal.

## Reproduction

Run the following from the root of the Hotline documentation checkout on GNU
Linux with a C compiler, Git, tar and the shx repository available locally.
Set `SHX` to that repository's directory. The commands create one private
temporary directory for source files, executables, the test file and its Finder
metadata. The archive command selects all four shx inputs by commit and path.

```sh
set -eu
fixture="$PWD/evidence/gap-remediation/2026-12-04/shx-cap-dates-01"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
rev=adb1bf8c8cb12f7eb2fa2c01673295a6312f262b
git -C "$SHX" archive -o "$work/source.tar" "$rev" hfs.c hfs.h hxd.h hotline.h
tar -xf "$work/source.tar" -C "$work"
cc -std=gnu11 -I "$work" "$fixture/conversion.c" -o "$work/conversion"
cc -std=gnu11 -include arpa/inet.h -I "$work" \
  "$fixture/storage.c" "$work/hfs.c" -o "$work/storage"
touch -d @946684842 "$work/fixture"
"$work/conversion" > "$work/conversion.txt"
"$work/storage" "$work/fixture" > "$work/storage.txt"
diff -u "$fixture/conversion.txt" "$work/conversion.txt"
diff -u "$fixture/storage.txt" "$work/storage.txt"
```

The conversion table gives input wire seconds, resulting header seconds and
recovered wire seconds. The storage table gives written and recovered header
words for creation and modification. A zero word is replaced independently by
the local file's modification time expressed in header seconds. The tests
exercise the helpers used by shx. The native server's timezone handling and
rollover remain open in GAP-020.

[shx HFS definitions](https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hfs.h)
and [metadata reader and writer](https://github.com/leynos/synhx-client/blob/adb1bf8c8cb12f7eb2fa2c01673295a6312f262b/hfs.c).
