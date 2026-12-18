/*
 * Opening and checking a recorder's media file (README section 3).  The
 * name has already passed vcon_name_parse; this layer still refuses
 * anything that is not a plain file directly inside the media directory.
 */
#ifndef VCON_MEDIA_H
#define VCON_MEDIA_H

#define VCON_MEDIA_OK          0
#define VCON_MEDIA_ABSENT      1  /* no such file (or directory) */
#define VCON_MEDIA_INCOMPLETE  2  /* still being written: retry later */
#define VCON_MEDIA_BAD         3  /* will never be usable */

typedef struct vcon_wav_info {
	unsigned channels;
	unsigned sample_rate;
	unsigned long long data_bytes;
	unsigned long long duration_ms;
} vcon_wav_info;

/*
 * Open name inside dir without following symlinks and without blocking;
 * accept only a regular file.  On VCON_MEDIA_OK *fd is the open file.
 */
int vcon_media_open(const char *dir, const char *name, int *fd);

/* Check that fd holds a complete PCM/extensible WAV and describe it. */
int vcon_wav_check(int fd, vcon_wav_info *info);

#endif
