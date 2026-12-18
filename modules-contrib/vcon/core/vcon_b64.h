/*
 * base64url without padding (RFC 4648 section 5), as core-05 section 2.3
 * requires for inline content.  Proxy-independent: no OpenSIPS or Kamailio
 * headers.
 */
#ifndef VCON_B64_H
#define VCON_B64_H
#include <stddef.h>

/* Encoded length of n input bytes, without the terminating NUL. */
size_t vcon_b64url_len(size_t n);

/*
 * Encode n bytes into out (capacity cap, including room for a NUL).
 * Returns the encoded length, or (size_t)-1 when out is too small, in which
 * case nothing is written.
 */
size_t vcon_b64url_encode(const unsigned char *in, size_t n, char *out, size_t cap);

/*
 * Decode n characters of unpadded base64url into out (capacity cap).
 * Strict: only the base64url alphabet, no padding or whitespace, and the
 * unused bits of the last character must be zero, so each byte string has
 * one spelling.  Returns the decoded length, or (size_t)-1 for malformed
 * input or a too-small out.
 */
size_t vcon_b64url_decode(const char *in, size_t n, unsigned char *out, size_t cap);

#endif
