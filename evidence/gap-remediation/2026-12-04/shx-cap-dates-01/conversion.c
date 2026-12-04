/* Print wire, CAP header and recovered wire seconds from the pinned shx macros.
 * The README compares the output with conversion.txt at the selected boundaries.
 */
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>
#include "hfs.h"

int main(void) {
    const uint32_t cases[] = {0u, 0x7fffffffu, 0x80000000u, 3029529599u, 3029529600u, 0xfffffffeu, 0xffffffffu};
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        uint32_t encoded = (uint32_t) hfs_m_to_htime(htonl(cases[i]));
        uint32_t recovered = ntohl(hfs_h_to_mtime(encoded));
        printf("%08x %08x %08x\n", cases[i], ntohl(encoded), recovered);
        if (recovered != cases[i]) return 1;
    }
    return 0;
}
