/*
 * content_hash per core-05 section 2.2: "sha512-" followed by the unpadded
 * base64url of the SHA-512 digest.  Computed by streaming the file, so a
 * long recording is never held in memory.
 */
#ifndef VCON_HASH_H
#define VCON_HASH_H

/* "sha512-" (7) + base64url of 64 bytes (86) */
#define VCON_HASH_STRLEN 93

/* Hash the whole file (from offset 0, regardless of the fd's position). */
int vcon_hash_fd(int fd, char out[VCON_HASH_STRLEN + 1]);

#endif
