#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "vcon_media.h"

int vcon_media_open(const char *dir, const char *name, int *fd)
{
	struct stat st;
	int dfd, f;

	*fd = -1;
	/* a bare file name only: no directory part, no dot names */
	if (!name[0] || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, ".."))
		return VCON_MEDIA_BAD;

	dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		return errno == ENOENT ? VCON_MEDIA_ABSENT : VCON_MEDIA_BAD;
	/* O_NOFOLLOW: a symlink fails with ELOOP; O_NONBLOCK: a FIFO opens
	 * without waiting for a writer and is then refused by S_ISREG */
	f = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
	close(dfd);
	if (f < 0)
		return errno == ENOENT ? VCON_MEDIA_ABSENT : VCON_MEDIA_BAD;
	if (fstat(f, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(f);
		return VCON_MEDIA_BAD;
	}
	*fd = f;
	return VCON_MEDIA_OK;
}

static unsigned rd32(const unsigned char *p)
{
	return (unsigned)p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24;
}

static unsigned rd16(const unsigned char *p)
{
	return (unsigned)p[0] | (unsigned)p[1] << 8;
}

int vcon_wav_check(int fd, vcon_wav_info *info)
{
	unsigned char h[12], ch[8], fmt[16];
	struct stat st;
	unsigned long long size, off, csize;
	int have_fmt = 0;
	unsigned block_align = 0;

	if (fstat(fd, &st) < 0)
		return VCON_MEDIA_BAD;
	size = (unsigned long long)st.st_size;
	if (size < 12)
		return VCON_MEDIA_INCOMPLETE;
	if (pread(fd, h, 12, 0) != 12)
		return VCON_MEDIA_INCOMPLETE;
	if (memcmp(h, "RIFF", 4) || memcmp(h + 8, "WAVE", 4))
		return VCON_MEDIA_BAD;
	/* the RIFF size is patched last: until then it does not match */
	if ((unsigned long long)rd32(h + 4) + 8 != size)
		return VCON_MEDIA_INCOMPLETE;

	for (off = 12; off + 8 <= size; off += 8 + csize + (csize & 1)) {
		if (pread(fd, ch, 8, (off_t)off) != 8)
			return VCON_MEDIA_INCOMPLETE;
		csize = rd32(ch + 4);
		if (!memcmp(ch, "fmt ", 4)) {
			if (csize < 16 || pread(fd, fmt, 16, (off_t)(off + 8)) != 16)
				return VCON_MEDIA_BAD;
			info->channels = rd16(fmt + 2);
			info->sample_rate = rd32(fmt + 4);
			block_align = rd16(fmt + 12);
			if (!info->channels || !info->sample_rate || !block_align)
				return VCON_MEDIA_BAD;
			have_fmt = 1;
		} else if (!memcmp(ch, "data", 4)) {
			if (!have_fmt)
				return VCON_MEDIA_BAD;
			if (off + 8 + csize > size)
				return VCON_MEDIA_INCOMPLETE;
			info->data_bytes = csize;
			info->duration_ms = csize / block_align * 1000ULL / info->sample_rate;
			return VCON_MEDIA_OK;
		}
	}
	/* ran off the end before a data chunk: still being written */
	return VCON_MEDIA_INCOMPLETE;
}
