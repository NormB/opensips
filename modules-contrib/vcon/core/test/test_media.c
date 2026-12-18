#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "check.h"
#include "../vcon_media.h"

static char dir[] = "/tmp/vcon-media-test-XXXXXX";

static void le32(unsigned char *p, unsigned v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void le16(unsigned char *p, unsigned v) { p[0] = v; p[1] = v >> 8; }

/*
 * Write a PCM WAV: channels, 8000 Hz, 16 bit, `frames` frames, optionally a
 * LIST chunk before data (ffmpeg writes one), with the RIFF and data sizes
 * either correct or as given (to simulate an unfinished file).
 */
static void wav(const char *name, unsigned ch, unsigned frames, int list,
		long riff_override, long data_override, size_t chop)
{
	unsigned char h[80];
	unsigned data = frames * ch * 2, n = 0;
	unsigned char *buf;
	size_t total;
	FILE *f;
	char path[256];

	memcpy(h, "RIFF", 4); n = 8;
	memcpy(h + n, "WAVE", 4); n += 4;
	memcpy(h + n, "fmt ", 4); le32(h + n + 4, 16); n += 8;
	le16(h + n, 1); le16(h + n + 2, ch); le32(h + n + 4, 8000);
	le32(h + n + 8, 8000 * ch * 2); le16(h + n + 12, ch * 2); le16(h + n + 14, 16); n += 16;
	if (list) { memcpy(h + n, "LIST", 4); le32(h + n + 4, 4); memcpy(h + n + 8, "INFO", 4); n += 12; }
	memcpy(h + n, "data", 4); le32(h + n + 4, data_override >= 0 ? (unsigned)data_override : data); n += 8;
	total = n + data;
	le32(h + 4, riff_override >= 0 ? (unsigned)riff_override : (unsigned)(total - 8));

	buf = calloc(1, total);
	memcpy(buf, h, n);
	snprintf(path, sizeof path, "%s/%s", dir, name);
	f = fopen(path, "wb");
	fwrite(buf, 1, total - chop, f);
	fclose(f);
	free(buf);
}

static void raw(const char *name, const char *bytes, size_t n)
{
	char path[256];
	FILE *f;
	snprintf(path, sizeof path, "%s/%s", dir, name);
	f = fopen(path, "wb");
	fwrite(bytes, 1, n, f);
	fclose(f);
}

static int open_rc(const char *name)
{
	int fd = -1, rc = vcon_media_open(dir, name, &fd);
	if (fd >= 0)
		close(fd);
	return rc;
}

static int wav_rc(const char *name, vcon_wav_info *wi)
{
	int fd = -1, rc = vcon_media_open(dir, name, &fd);
	if (rc != VCON_MEDIA_OK)
		return rc;
	rc = vcon_wav_check(fd, wi);
	close(fd);
	return rc;
}

void test_media(void)
{
	vcon_wav_info wi;
	char path[256], target[256];

	if (!mkdtemp(dir)) {
		CHECK(!"mkdtemp");
		return;
	}

	/* complete WAVs: mono, stereo, with a LIST chunk before data */
	wav("mono.wav", 1, 8000, 0, -1, -1, 0);
	CHECK(wav_rc("mono.wav", &wi) == VCON_MEDIA_OK);
	CHECK(wi.channels == 1 && wi.duration_ms == 1000);
	wav("stereo.wav", 2, 12000, 1, -1, -1, 0);
	CHECK(wav_rc("stereo.wav", &wi) == VCON_MEDIA_OK);
	CHECK(wi.channels == 2 && wi.duration_ms == 1500);
	/* zero-length audio is complete but empty: reported as such */
	wav("empty-audio.wav", 1, 0, 0, -1, -1, 0);
	CHECK(wav_rc("empty-audio.wav", &wi) == VCON_MEDIA_OK);
	CHECK(wi.duration_ms == 0);

	/* unfinished: last buffer not yet flushed (file shorter than headers say) */
	wav("short.wav", 1, 8000, 0, -1, -1, 100);
	CHECK(wav_rc("short.wav", &wi) == VCON_MEDIA_INCOMPLETE);
	/* unfinished: ffmpeg placeholder sizes before the trailer patch */
	wav("placeholder.wav", 1, 8000, 0, 0xffffffffL, 0xffffffffL, 0);
	CHECK(wav_rc("placeholder.wav", &wi) == VCON_MEDIA_INCOMPLETE);
	wav("zero-hdr.wav", 1, 8000, 0, 0, 0, 0);
	CHECK(wav_rc("zero-hdr.wav", &wi) == VCON_MEDIA_INCOMPLETE);
	/* data chunk claims more than the file holds */
	wav("bigdata.wav", 1, 8000, 0, -1, 99999999, 0);
	CHECK(wav_rc("bigdata.wav", &wi) == VCON_MEDIA_INCOMPLETE);

	/* not a WAV at all */
	raw("text.wav", "hello, this is not audio at all......................", 54);
	CHECK(wav_rc("text.wav", &wi) == VCON_MEDIA_BAD);
	raw("tiny.wav", "RIFF", 4);
	CHECK(wav_rc("tiny.wav", &wi) == VCON_MEDIA_INCOMPLETE);
	raw("zero.wav", "", 0);
	CHECK(wav_rc("zero.wav", &wi) == VCON_MEDIA_INCOMPLETE);
	/* RIFF but no fmt chunk before data */
	{
		unsigned char b[20];
		memcpy(b, "RIFF", 4); le32(b + 4, 12); memcpy(b + 8, "WAVE", 4);
		memcpy(b + 12, "data", 4); le32(b + 16, 0);
		raw("nofmt.wav", (const char *)b, sizeof b);
		CHECK(wav_rc("nofmt.wav", &wi) == VCON_MEDIA_BAD);
	}

	/* the file must be a regular file reached without symlinks */
	CHECK(open_rc("absent.wav") == VCON_MEDIA_ABSENT);
	snprintf(target, sizeof target, "%s/mono.wav", dir);
	snprintf(path, sizeof path, "%s/link.wav", dir);
	CHECK(symlink(target, path) == 0);
	CHECK(open_rc("link.wav") == VCON_MEDIA_BAD);
	snprintf(path, sizeof path, "%s/link-etc.wav", dir);
	CHECK(symlink("/etc/passwd", path) == 0);
	CHECK(open_rc("link-etc.wav") == VCON_MEDIA_BAD);
	snprintf(path, sizeof path, "%s/sub.wav", dir);
	CHECK(mkdir(path, 0700) == 0);
	CHECK(open_rc("sub.wav") == VCON_MEDIA_BAD);
	snprintf(path, sizeof path, "%s/fifo.wav", dir);
	CHECK(mkfifo(path, 0600) == 0);
	CHECK(open_rc("fifo.wav") == VCON_MEDIA_BAD);   /* must not block */
	/* names with a directory part are refused even if the file exists */
	CHECK(open_rc("../etc/passwd") == VCON_MEDIA_BAD);
	CHECK(open_rc("./mono.wav") == VCON_MEDIA_BAD);
	CHECK(open_rc("") == VCON_MEDIA_BAD);
	/* the media directory itself may not be a symlink-free requirement; a
	 * missing directory is "absent", not a crash */
	{
		int fd = -1;
		CHECK(vcon_media_open("/nonexistent-vcon-dir", "mono.wav", &fd) == VCON_MEDIA_ABSENT);
		CHECK(fd == -1);
	}

	/* clean up */
	{
		char cmd[300];
		snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
		CHECK(system(cmd) == 0);
	}
}
