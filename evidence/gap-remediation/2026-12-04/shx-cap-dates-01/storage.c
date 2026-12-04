/* Exercise the pinned shx CAP metadata writer and reader on a temporary file.
 * The README fixes its modification time to CAP second 42 for the zero-date cases.
 */
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include "hfs.h"

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const uint32_t header_dates[][2] = {{0xffffffff, 1}, {0, 1}, {1, 0}, {0, 0}};
    for (size_t i = 0; i < 4; ++i) {
        struct hfsinfo written = {0}, read_back = {0};
        written.create_time = htonl(header_dates[i][0]);
        written.modify_time = htonl(header_dates[i][1]);
        hfsinfo_write(argv[1], &written);
        hfsinfo_read(argv[1], &read_back);
        uint32_t created = ntohl(read_back.create_time);
        uint32_t modified = ntohl(read_back.modify_time);
        printf("%08x %08x -> %08x %08x\n", header_dates[i][0], header_dates[i][1], created, modified);
        if (created != (header_dates[i][0] ? header_dates[i][0] : 42)) return 1;
        if (modified != (header_dates[i][1] ? header_dates[i][1] : 42)) return 1;
    }
    return 0;
}
