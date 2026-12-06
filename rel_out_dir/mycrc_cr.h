/* clean-room interface header for mycrc - declarations only, rendered from the interface model */
#ifndef BTS_CR_MYCRC_H
#define BTS_CR_MYCRC_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int my_crc8(unsigned int crc, const unsigned char *buf, int len);

#ifdef __cplusplus
}
#endif

#endif /* BTS_CR_MYCRC_H */
