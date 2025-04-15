/*
 *
 * gcc -std=c23 -D_XOPEN_SOURCE main.c -I/usr/include -L/usr/lib -lz -o main &&
 * ./main
 *
 */

#include "zlib.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <time.h>

#define NPK_MAGIC ((0xba << 24) | (0xd0 << 16) | (0xf1 << 8) | (0x1e << 0))

struct npk_header {
	uint32_t magic;
	uint32_t len;
} __attribute__((packed, scalar_storage_order("little-endian")));

struct npk_part {
	uint16_t type;
	uint32_t len;
} __attribute__((packed, scalar_storage_order("little-endian")));

typedef struct npk_part_node {
	struct npk_part part;
	size_t offset;
	char *bytes;
	struct npk_part_node *next;
} npk_node;

enum npk_part_type {
	PART_INFO = 1,
	PART_DESCRIPTION,
	PART_DEPS,
	PART_ZLIB,
	PART_INSTALL_SCRIPT = 7,
	PART_SIG = 9,
	PART_ARCH = 0x10,
	PART_SQUASH = 0x15,
	PART_NULL,
	PART_DIGEST,
	PART_CHANNEL,
	PART_STARTMARKER
};

struct npk_file_item {
	uint16_t st_mode;
	uint16_t unknown2;
	uint16_t unknown3;
	uint16_t unknown4;
	int32_t time1;
	uint32_t unknown6;
	int32_t time2;
	uint16_t unknown8;
	uint16_t unknown9;
	uint32_t size;
	uint16_t name_len;
	unsigned char name[];
} __attribute__((packed, scalar_storage_order("little-endian")));

typedef struct npk_file_item_node {
	size_t offset;
	struct npk_file_item_node *next;
	char *bytes;
	struct npk_file_item file_item;
} file_node;

static time_t mtime;

static void hexdump(const void *addr, size_t len)
{
	for (unsigned int i = 0; i < len; i++) {
		if (i % 0x10 == 0)
			printf("0x%px  ", addr + i);
		printf("%02x ", *(unsigned char *)(addr + i));
		if (i % 0x10 == 7)
			printf(" ");
		else if (i % 0x10 == 0xf)
			printf("\n");
	}
	printf("\n");
}

static void print_npk_part(npk_node *current)
{
	printf("NPK node offset: 0x%06lx type: 0x%02x len: (0x%06x)\n",
	       current->offset, current->part.type, current->part.len);
}

static void print_file_node(file_node *current)
{
	time_t epoc;
	size_t payload_len;
	if (current->offset)
		printf("offset: 0x%lx\n", current->offset);
	printf("name: ");
	for (int i = 0; i < current->file_item.name_len; ++i)
		putc(current->file_item.name[i], stdout);
	printf("\n");
	printf("size: 0x%x\n", current->file_item.size);
	printf("st_mode: 0x%x\n", current->file_item.st_mode);
	epoc = (time_t)current->file_item.time1;
	printf("time1: 0x%x: %s", current->file_item.time1, ctime(&epoc));
	epoc = (time_t)current->file_item.time2;
	printf("time2: 0x%x: %s", current->file_item.time2, ctime(&epoc));
	hexdump((const void *)&current->file_item,
		sizeof(current->file_item) + current->file_item.name_len);
	payload_len = current->file_item.size;
	if (current->bytes != NULL && payload_len) {
		printf("payload. len: 0x%lx", payload_len);
		if (payload_len > 0x20) {
			printf(" (truncated display)");
			payload_len = 0x20;
		}
		printf("\n");
		hexdump((const void *)current->bytes, payload_len);
	}
}

static bool fileitem_name_matches(struct npk_file_item *current,
				  size_t name_len, char *name)
{
	return (current->name_len == name_len &&
		(memcmp(current->name, name, name_len) == 0));
}

/* take an uncompressed NPK zlib filesystem container,
 * and turn it into a list of file nodes
 * return the list head
 */
static file_node *parse_file_container(FILE *fp)
{
	int err;
	struct npk_file_item file_item;
	file_node *head;
	file_node *current;
	file_node *previous;
	file_node *next;

	current = NULL;
	head = NULL;
	previous = NULL;

	while (true) {
		/* read into a function owned variable struct,
		 * alloc (with space for name) and copy later */
		err = fread(&file_item, sizeof(file_item), 1, fp);
		if (err != 1) {
			/* if we fail to read the whole header,
			 * and we have not reached EOF, error */
			if (!feof(fp))
				goto free_node_parse_list;
			break;
		}

		/* store pointer for previous list node,
		 * so that we can set its next,
		 * once we have a known good next */
		if (current != NULL)
			previous = current;

		current =
		    (file_node *)malloc(sizeof(file_node) + file_item.name_len);
		if (current == NULL) {
			printf("file node list init error\n");
			goto free_node_parse_list;
		}

		current->next = NULL;
		current->bytes = NULL;

		/* set list head if not already set */
		if (head == NULL)
			head = current;

		/* set list next for previous node */
		if (previous != NULL)
			previous->next = current;

		current->offset = ftell(fp) - sizeof(file_item);

		memcpy(&current->file_item, &file_item, sizeof(file_item));
		err =
		    fread(&current->file_item.name, file_item.name_len, 1, fp);
		if (err != 1)
			goto free_node_parse_list;
		err = fseek(fp, file_item.size, SEEK_CUR);
	}
	return head;

free_node_parse_list:
	current = head;
	while (current != NULL) {
		next = current->next;
		current->next = NULL;
		free(current);
		current = next;
	}
	return NULL;
}

/* take a (bootable) ELF,
 * pack it into an NPK ZLIB filesystem layout,
 * (with minimum nodes and settings that RouterBOOT booted:
 * boot folder, boot/kernel ELF, UPGRADED file),
 * to be later deflated (level 0),
 * then packed into an NPK */
static int pack_elf_into_filesystem(FILE *elf, FILE *dest)
{
	const char boot_name[] = "boot";
	const char boot_kernel_name[] = "boot/kernel";
	const char upgraded_name[] = "UPGRADED";
	const uint32_t mode_755 =
	    S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
	const uint32_t mode_644 = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
	time_t now;
	file_node *head;
	file_node *current;
	file_node *previous;
	size_t elf_len;
	int err;

	head = NULL;
	current = NULL;
	previous = NULL;

	err = -1;

	if (mtime > 0)
		now = mtime;
	else
		now = time(NULL);

	/* first entry is boot directory */
	current =
	    (file_node *)malloc(sizeof(file_node) + sizeof(boot_name) - 1);
	if (current == NULL)
		goto free_node_build_list;
	head = current;
	memset(&current->file_item, 0, sizeof(current->file_item));
	current->next = NULL;
	current->bytes = NULL;
	current->file_item.st_mode = S_IFDIR | mode_755;
	current->file_item.size = 0;
	current->file_item.time2 = current->file_item.time1 = (uint32_t)now;
	current->file_item.name_len = sizeof(boot_name) - 1;
	memcpy(current->file_item.name, &boot_name, sizeof(boot_name) - 1);
	previous = current;

	/* second entry is the boot ELF file */
	fseek(elf, 0L, SEEK_END);
	elf_len = ftell(elf);
	rewind(elf);
	current = (file_node *)malloc(sizeof(file_node) +
				      sizeof(boot_kernel_name) - 1);
	if (current == NULL)
		goto free_node_build_list;
	previous->next = current;
	memset(&current->file_item, 0, sizeof(current->file_item));
	current->next = NULL;
	current->bytes = NULL;
	current->file_item.st_mode = S_IFREG | mode_755;
	current->file_item.size = elf_len;
	current->file_item.time2 = current->file_item.time1 = (uint32_t)now;
	current->file_item.name_len = sizeof(boot_kernel_name) - 1;
	memcpy(current->file_item.name, &boot_kernel_name,
	       sizeof(boot_kernel_name) - 1);
	previous = current;

	/* third entry is empty UPGRADED file (with a payload) */
	current =
	    (file_node *)malloc(sizeof(file_node) + sizeof(upgraded_name) - 1);
	if (current == NULL)
		goto free_node_build_list;
	previous->next = current;
	memset(&current->file_item, 0, sizeof(current->file_item));
	current->next = NULL;
	current->bytes = NULL;
	current->file_item.st_mode = S_IFREG | mode_644;
	current->file_item.size = 0x20;
	current->file_item.time2 = current->file_item.time1 = (uint32_t)now;
	current->file_item.name_len = sizeof(upgraded_name) - 1;
	memcpy(current->file_item.name, &upgraded_name,
	       sizeof(upgraded_name) - 1);
	current->bytes = malloc(current->file_item.size);
	memset(current->bytes, 0, current->file_item.size);

	/* write header, name, [and bytes] out for each node */
	current = head;
	while (current != NULL) {
		// print_file_node(current);
		err = fwrite(&current->file_item,
			     sizeof(current->file_item) +
				 current->file_item.name_len,
			     1, dest);
		if (err < 1) {
			printf("error: short node header write: 0x%x\n", err);
			goto free_node_build_list;
		}

		if (current->file_item.size > 0) {
			/* copy bytes payload */
			if (current->bytes != NULL) {
				err = fwrite(current->bytes,
					     current->file_item.size, 1, dest);
				if (err < 1) {
					printf("error: short bytes write\n");
					goto free_node_build_list;
				}

			} else if (fileitem_name_matches(
				       &current->file_item,
				       sizeof(boot_kernel_name) - 1,
				       (char *)&boot_kernel_name)) {
				int c;
				/* copy ELF into file item */
				while ((c = fgetc(elf)) != EOF)
					fputc(c, dest);
			}
		}
		current = current->next;
	}

	err = 0;

free_node_build_list:
	current = head;
	while (current != NULL) {
		previous = current;
		current = previous->next;
		previous->next = NULL;
		free(previous);
	}

	return err;
}

static npk_node *parse_npk(FILE *fp, size_t file_len)
{
	int err;
	struct npk_header header;
	size_t file_len_expected;
	npk_node *head;
	npk_node *current;
	npk_node *next;

	err = fread(&header, sizeof(header), 1, fp);
	if (err != 1) {
		printf("error reading NPK header\n");
		return NULL;
	}

	if (header.magic != (unsigned int)NPK_MAGIC) {
		printf("bad NPK magic\n");
		return NULL;
	}

	if (file_len < (file_len_expected = (sizeof(header) + header.len)))
		printf("NPK file shorter than expected: 0x%lx\n",
		       file_len_expected);
	else if (file_len > file_len_expected)
		printf("NPK file longer than expected: 0x%lx\n",
		       file_len_expected);

	head = NULL;
	head = (npk_node *)malloc(sizeof(npk_node));
	if (head == NULL) {
		printf("list init error\n");
		return NULL;
	}
	head->next = NULL;
	head->offset = -1;
	current = head;

	while (true) {
		err = fread(&current->part, sizeof(current->part), 1, fp);
		if (err != 1) {
			if (!feof(fp)) {
				printf("fread err: %d errno:%d\n", err, errno);
				goto free_parse_list;
			}
			current = head;
			if (head->next == NULL)
				break;
			while (current->next->next != NULL) {
				current = current->next;
			}
			free(current->next);
			current->next = NULL;
			break;
		}

		current->offset = ftell(fp) - sizeof(current->part);
		err = fseek(fp, current->part.len, SEEK_CUR);

		if ((size_t)ftell(fp) == file_len_expected) {
			break;
		} else if ((size_t)ftell(fp) > file_len_expected) {
			printf("part parse error\n");
			break;
		}

		current->next = (npk_node *)malloc(sizeof(npk_node));
		current->next->next = NULL;
		current->next->offset = -1;
		current = current->next;
	}

	return head;

free_parse_list:
	current = head;
	while (current != NULL) {
		next = current->next;
		current->next = NULL;
		free(current);
		current = next;
	}
	return NULL;
}

/* take a packed and compressed NPK ZLIB filesystem,
 * pack it into minimum NPK structure needed for
 * RouterBOOT to boot:
 * NPK start marker
 * NPK NULL block, so squashFS payload is 0x1000 aligned
 * NPK squashfs, which has payload, and is start & end 0x1000 aligned
 * NPK ZLIB filesystem
 * NPK type 0x10, footer payload 0x49
 * */
static int pack_filesystem_into_npk(FILE *packed_fs, FILE *dest)
{
	int err;
	struct npk_header header;
	size_t file_len_counter;
	const char footer_bytes = '\x49';

	npk_node *head;
	npk_node *current;
	npk_node *previous;

	err = -1;

	file_len_counter = 0;

	header.magic = NPK_MAGIC;
	header.len = 0;
	file_len_counter += sizeof(header);

	current = (npk_node *)malloc(sizeof(npk_node));
	if (current == NULL)
		goto free_npk_build_list;
	current->offset = file_len_counter;
	current->bytes = NULL;
	current->next = NULL;
	head = current;
	previous = current;
	file_len_counter += sizeof(current->part);
	current->part.type = PART_STARTMARKER;
	current->part.len = 0;
	file_len_counter += current->part.len;

	current = (npk_node *)malloc(sizeof(npk_node));
	if (current == NULL)
		goto free_npk_build_list;
	current->offset = file_len_counter;
	current->bytes = NULL;
	current->next = NULL;
	previous->next = current;
	previous = current;
	file_len_counter += sizeof(current->part);
	current->part.type = PART_NULL;
	/* enough null bytes to make squashfs payload 0x1000 aligned */
	current->part.len =
	    0x1000 - sizeof(current->part) - (file_len_counter % 0x1000);
	file_len_counter += current->part.len;

	current = (npk_node *)malloc(sizeof(npk_node));
	if (current == NULL)
		goto free_npk_build_list;
	current->offset = file_len_counter;
	current->bytes = NULL;
	current->next = NULL;
	previous->next = current;
	previous = current;
	file_len_counter += sizeof(current->part);
	current->part.type = PART_SQUASH;
	/* enough (can be null) bytes to make squashfs len 0x1000 aligned */
	current->part.len = 0x1000;
	file_len_counter += current->part.len;

	/* pack our filesystem node */
	current = (npk_node *)malloc(sizeof(npk_node));
	if (current == NULL)
		goto free_npk_build_list;
	current->offset = file_len_counter;
	current->bytes = NULL;
	current->next = NULL;
	previous->next = current;
	previous = current;
	file_len_counter += sizeof(current->part);
	current->part.type = PART_ZLIB;
	fseek(packed_fs, 0L, SEEK_END);
	current->part.len = ftell(packed_fs);
	rewind(packed_fs);
	file_len_counter += current->part.len;

	/* NPK footer node */
	current = (npk_node *)malloc(sizeof(npk_node));
	if (current == NULL)
		goto free_npk_build_list;
	current->offset = file_len_counter;
	current->bytes = (char *)&footer_bytes;
	current->next = NULL;
	previous->next = current;
	previous = NULL;
	file_len_counter += sizeof(current->part);
	current->part.type = PART_ARCH;
	current->part.len = sizeof(footer_bytes);
	file_len_counter += current->part.len;

	header.len = file_len_counter - sizeof(header);

	/* write header & len */
	err = fwrite(&header, sizeof(header), 1, dest);
	if (err < 1) {
		printf("error: short header write: 0x%x\n", err);
		goto free_npk_build_list;
	}

	printf("packed NPK partition details:\n");
	current = head;
	/* write type & len out for each part */
	while (current != NULL) {
		printf("offset 0x%lx, part type %d\n", ftell(dest),
		       current->part.type);
		err = fwrite(&current->part, sizeof(current->part), 1, dest);
		if (err < 1) {
			printf("error: short npk header write: 0x%x\n", err);
			goto free_npk_build_list;
		}

		if (current->part.len > 0) {
			/* copy bytes payload */
			if (current->bytes != NULL) {
				err = fwrite(current->bytes, current->part.len,
					     1, dest);
				if (err < 1) {
					printf("error: short bytes write\n");
					goto free_npk_build_list;
				}

			} else if (current->part.type == PART_ZLIB) {
				int c;
				/* copy filesystem payload into NPK file */
				while ((c = fgetc(packed_fs)) != EOF) {
					fputc(c, dest);
				}
			} else {
				/* null bytes into NPK file, skip past */
				fseek(dest, current->part.len, SEEK_CUR);
			}
		}
		current = current->next;
	}

	err = 0;

free_npk_build_list:
	current = head;
	while (current != NULL) {
		previous = current;
		current = previous->next;
		previous->next = NULL;
		free(previous);
	}
	return err;
}

static npk_node *get_npk_zlib_node(npk_node *head)
{
	npk_node *current;

	current = head;
	while (current != NULL) {
		if (current->part.type == PART_ZLIB) {
			return current;
		}
		current = current->next;
	}
	return NULL;
}

/* from zlib zpipe.c, modified for level and chunk params */
/* Compress from file source to file dest until EOF on source.
   def() returns Z_OK on success, Z_MEM_ERROR if memory could not be
   allocated for processing, Z_STREAM_ERROR if an invalid compression
   level is supplied, Z_VERSION_ERROR if the version of zlib.h and the
   version of the library linked do not match, or Z_ERRNO if there is
   an error reading or writing the files. */
static int def(FILE *source, FILE *dest, int level, size_t chunk)
{
	int ret, flush;
	unsigned have;
	z_stream strm;
	unsigned char in[chunk];
	unsigned char out[chunk];

	/* allocate deflate state */
	strm.zalloc = Z_NULL;
	strm.zfree = Z_NULL;
	strm.opaque = Z_NULL;
	ret = deflateInit(&strm, level);
	if (ret != Z_OK)
		return ret;

	/* compress until end of file */
	do {
		strm.avail_in = fread(in, 1, chunk, source);
		if (ferror(source)) {
			(void)deflateEnd(&strm);
			return Z_ERRNO;
		}
		flush = feof(source) ? Z_FINISH : Z_NO_FLUSH;
		strm.next_in = in;

		/* run deflate() on input until output buffer not full, finish
		   compression if all of source has been read in */
		do {
			strm.avail_out = chunk;
			strm.next_out = out;
			ret = deflate(&strm, flush);   /* no bad return value */
			assert(ret != Z_STREAM_ERROR); /* state not clobbered */
			have = chunk - strm.avail_out;
			if (fwrite(out, 1, have, dest) != have ||
			    ferror(dest)) {
				(void)deflateEnd(&strm);
				return Z_ERRNO;
			}
		} while (strm.avail_out == 0);
		assert(strm.avail_in == 0); /* all input will be used */

		/* done when last data in file processed */
	} while (flush != Z_FINISH);
	assert(ret == Z_STREAM_END); /* stream will be complete */

	/* clean up and return */
	(void)deflateEnd(&strm);
	return Z_OK;
}

/* from zlib zpipe.c, modified for chunk param */
/* Decompress from file source to file dest until stream ends or EOF.
   inf() returns Z_OK on success, Z_MEM_ERROR if memory could not be
   allocated for processing, Z_DATA_ERROR if the deflate data is
   invalid or incomplete, Z_VERSION_ERROR if the version of zlib.h and
   the version of the library linked do not match, or Z_ERRNO if there
   is an error reading or writing the files. */
static int inf(FILE *source, FILE *dest, size_t chunk)
{
	int ret;
	unsigned have;
	z_stream strm;
	unsigned char in[chunk];
	unsigned char out[chunk];

	/* allocate inflate state */
	strm.zalloc = Z_NULL;
	strm.zfree = Z_NULL;
	strm.opaque = Z_NULL;
	strm.avail_in = 0;
	strm.next_in = Z_NULL;
	ret = inflateInit(&strm);
	if (ret != Z_OK)
		return ret;

	/* decompress until deflate stream ends or end of file */
	do {
		strm.avail_in = fread(in, 1, chunk, source);
		if (ferror(source)) {
			(void)inflateEnd(&strm);
			return Z_ERRNO;
		}
		if (strm.avail_in == 0)
			break;
		strm.next_in = in;

		/* run inflate() on input until output buffer not full */
		do {
			strm.avail_out = chunk;
			strm.next_out = out;
			ret = inflate(&strm, Z_NO_FLUSH);
			assert(ret != Z_STREAM_ERROR); /* state not clobbered */
			switch (ret) {
			case Z_NEED_DICT:
				ret = Z_DATA_ERROR; /* and fall through */
				__attribute__((fallthrough));
			case Z_DATA_ERROR:
				__attribute__((fallthrough));
			case Z_MEM_ERROR:
				(void)inflateEnd(&strm);
				return ret;
			}
			have = chunk - strm.avail_out;
			if (fwrite(out, 1, have, dest) != have ||
			    ferror(dest)) {
				(void)inflateEnd(&strm);
				return Z_ERRNO;
			}
		} while (strm.avail_out == 0);

		/* done when inflate() says it's done */
	} while (ret != Z_STREAM_END);

	/* clean up and return */
	(void)inflateEnd(&strm);
	return ret == Z_STREAM_END ? Z_OK : Z_DATA_ERROR;
}

/* from zlib zpipe.c */
/* report a zlib or i/o error */
static void zerr(int ret)
{
	fputs("zpipe: ", stderr);
	switch (ret) {
	case Z_ERRNO:
		if (ferror(stdin))
			fputs("error reading stdin\n", stderr);
		if (ferror(stdout))
			fputs("error writing stdout\n", stderr);
		break;
	case Z_STREAM_ERROR:
		fputs("invalid compression level\n", stderr);
		break;
	case Z_DATA_ERROR:
		fputs("invalid or incomplete deflate data\n", stderr);
		break;
	case Z_MEM_ERROR:
		fputs("out of memory\n", stderr);
		break;
	case Z_VERSION_ERROR:
		fputs("zlib version mismatch!\n", stderr);
	}
}

struct npk_packer_mode_param {
	FILE *infile;
	FILE *outfile;
};

static int mode_parse_npk(struct npk_packer_mode_param *params)
{
	FILE *infile;

	int err;
	size_t flen;
	npk_node *head;
	npk_node *current;
	npk_node *next;

	infile = params->infile;
	err = 0;

	fseek(infile, 0L, SEEK_END);
	flen = ftell(infile);
	rewind(infile);

	head = parse_npk(infile, flen);
	if (head == NULL) {
		err = -1;
		goto mode_parse_free;
	}

	current = head;
	while (current != NULL) {
		print_npk_part(current);
		current = current->next;
	}

	err = 0;

mode_parse_free:
	current = head;
	while (current != NULL) {
		next = current->next;
		free(current);
		current = next;
	}

	return err;
}

static int mode_pack_file_into_fs(struct npk_packer_mode_param *params)
{
	int err;
	printf("%s\n", __func__);
	err = pack_elf_into_filesystem(params->infile, params->outfile);
	return err;
}

static int mode_deflate_fs(struct npk_packer_mode_param *params)
{
	int err;
	printf("%s\n", __func__);
	err = def(params->infile, params->outfile, 0, 0x8000);
	if (err)
		zerr(err);
	return err;
}

static int mode_pack_zlib_into_npk(struct npk_packer_mode_param *params)
{
	int err;
	printf("%s\n", __func__);
	err = pack_filesystem_into_npk(params->infile, params->outfile);
	return err;
}

static int mode_pack_file_into_fs_into_npk(struct npk_packer_mode_param *params)
{
	int err;
	struct npk_packer_mode_param params_tmp;
	FILE *fp_tmp_fs;
	FILE *fp_tmp_zlib;

	printf("%s\n", __func__);

	fp_tmp_fs = NULL;
	fp_tmp_zlib = NULL;

	fp_tmp_fs = tmpfile();
	params_tmp.infile = params->infile;
	params_tmp.outfile = fp_tmp_fs;
	err = mode_pack_file_into_fs(&params_tmp);
	if (err != 0) {
		printf("error packing FS\n");
		goto mode_pack_err;
	}

	fseek(fp_tmp_fs, 0L, SEEK_SET);
	fp_tmp_zlib = tmpfile();
	params_tmp.infile = params_tmp.outfile;
	params_tmp.outfile = fp_tmp_zlib;
	err = mode_deflate_fs(&params_tmp);
	if (err != 0) {
		printf("error deflating packed FS\n");
		goto mode_pack_err;
	}

	fseek(fp_tmp_zlib, 0L, SEEK_SET);
	params_tmp.infile = params_tmp.outfile;
	params_tmp.outfile = params->outfile;
	err = mode_pack_zlib_into_npk(&params_tmp);
	if (err != 0) {
		printf("error packed NPK\n");
		goto mode_pack_err;
	}

mode_pack_err:
	fclose(fp_tmp_fs);
	fclose(fp_tmp_zlib);

	return err;
}

static int mode_find_fs(struct npk_packer_mode_param *params)
{
	FILE *infile;

	int err;
	size_t flen;
	npk_node *head;
	npk_node *current;
	npk_node *next;

	infile = params->infile;
	err = -1;

	fseek(infile, 0L, SEEK_END);
	flen = ftell(infile);
	rewind(infile);

	current = head = parse_npk(infile, flen);
	if (head == NULL) {
		goto mode_find_free;
	}

	current = get_npk_zlib_node(head);
	print_npk_part(current);

	if (current->part.len && current->offset) {
		int c;
		flen = current->part.len;
		fseek(params->infile, current->offset + sizeof(current->part),
		      SEEK_SET);
		for (size_t i = flen; i > 0; i--) {
			if ((c = fgetc(params->infile)) != EOF)
				fputc(c, params->outfile);
		}
	}

	err = 0;

mode_find_free:
	current = head;
	while (current != NULL) {
		next = current->next;
		free(current);
		current = next;
	}

	return err;
}

static int mode_inflate_fs(struct npk_packer_mode_param *params)
{
	int err;
	printf("%s\n", __func__);
	err = inf(params->infile, params->outfile, 0x8000);
	if (err)
		zerr(err);
	return err;
}

static int mode_parse_fs(struct npk_packer_mode_param *params)
{
	int err;
	file_node *head;
	file_node *current;
	file_node *next;

	err = -1;

	printf("%s\n", __func__);

	current = head = parse_file_container(params->infile);
	if (current == NULL)
		goto free_mode_parse_fs;

	while (current != NULL) {
		print_file_node(current);
		current = current->next;
	}

	err = 0;

free_mode_parse_fs:
	current = head;
	while (current != NULL) {
		next = current->next;
		free(current);
		current = next;
	}

	return err;
}

static int
mode_extract_bootkernel_from_inflated_fs(struct npk_packer_mode_param *params)
{
	int err;
	file_node *head;
	file_node *current;
	file_node *next;
	const char boot_kernel_name[] = "boot/kernel";

	err = -1;

	printf("%s\n", __func__);

	current = head = parse_file_container(params->infile);
	if (current == NULL)
		goto free_mode_extract_bootkernel;

	while (current != NULL) {
		if (fileitem_name_matches(&current->file_item,
					  sizeof(boot_kernel_name) - 1,
					  (char *)&boot_kernel_name)) {
			print_file_node(current);
			break;
		}
		current = current->next;
		if (current == NULL)
			goto free_mode_extract_bootkernel;
	}

	if (current->file_item.size && current->offset) {
		int c;
		fseek(params->infile,
		      current->offset + sizeof(current->file_item) +
			  current->file_item.name_len,
		      SEEK_SET);
		for (size_t i = current->file_item.size; i > 0; i--) {
			if ((c = fgetc(params->infile)) != EOF)
				fputc(c, params->outfile);
		}
	}

	err = 0;

free_mode_extract_bootkernel:
	current = head;
	while (current != NULL) {
		next = current->next;
		free(current);
		current = next;
	}

	return err;
}

static int mode_unpack_bootkernel_from_npk(struct npk_packer_mode_param *params)
{
	int err;
	struct npk_packer_mode_param params_tmp;
	FILE *fp_tmp_fs;
	FILE *fp_tmp_inflate;

	printf("%s\n", __func__);

	fp_tmp_fs = NULL;
	fp_tmp_inflate = NULL;

	fp_tmp_fs = tmpfile();
	params_tmp.infile = params->infile;
	params_tmp.outfile = fp_tmp_fs;
	err = mode_find_fs(&params_tmp);
	if (err != 0) {
		printf("error finding FS\n");
		goto mode_unpack_err;
	}

	fseek(fp_tmp_fs, 0L, SEEK_SET);
	fp_tmp_inflate = tmpfile();
	params_tmp.infile = params_tmp.outfile;
	params_tmp.outfile = fp_tmp_inflate;
	err = mode_inflate_fs(&params_tmp);
	if (err != 0) {
		printf("error inflating packed FS\n");
		goto mode_unpack_err;
	}

	fseek(fp_tmp_inflate, 0L, SEEK_SET);
	params_tmp.infile = params_tmp.outfile;
	params_tmp.outfile = params->outfile;
	err = mode_extract_bootkernel_from_inflated_fs(&params_tmp);
	if (err != 0) {
		printf("error extracting bootkernel from inflated FS\n");
		goto mode_unpack_err;
	}

mode_unpack_err:
	fclose(fp_tmp_fs);
	fclose(fp_tmp_inflate);

	return err;
}

enum npk_packer_mode {
	MODE_UNSET = 0,
	MODE_PARSE_NPK,
	MODE_PACK_FILE_INTO_FS,
	MODE_DEFLATE_ZLIB_FS,
	MODE_PACK_FS_INTO_NPK,
	MODE_PACK_FILE_INTO_FS_INTO_NPK,
	MODE_FIND_FS,
	MODE_INFLATE_ZLIB_FS,
	MODE_PARSE_FS,
	MODE_EXTRACT_BOOTKERNEL,
	MODE_EXTRACT_BOOTKERNEL_FROM_NPK,
	MODE_LAST
};

/* MODE index must match enum above */
static struct npk_packer_mode_map {
	const enum npk_packer_mode mode;
	const char *name;
	const bool outfile_required;
	int (*function)(struct npk_packer_mode_param *params);
} const mode_map[] = {{.mode = MODE_UNSET,
		       .name = "",
		       .outfile_required = NULL,
		       .function = NULL},
		      {.mode = MODE_PARSE_NPK,
		       .name = "parse_npk",
		       .outfile_required = false,
		       .function = &mode_parse_npk},
		      {.mode = MODE_PACK_FILE_INTO_FS,
		       .name = "pack_file_into_fs",
		       .outfile_required = true,
		       .function = &mode_pack_file_into_fs},
		      {.mode = MODE_DEFLATE_ZLIB_FS,
		       .name = "deflate_fs",
		       .outfile_required = true,
		       .function = &mode_deflate_fs},
		      {.mode = MODE_PACK_FS_INTO_NPK,
		       .name = "pack_zlib_into_npk",
		       .outfile_required = true,
		       .function = &mode_pack_zlib_into_npk},
		      {.mode = MODE_PACK_FILE_INTO_FS_INTO_NPK,
		       .name = "pack_file_into_fs_into_npk",
		       .outfile_required = true,
		       .function = &mode_pack_file_into_fs_into_npk},
		      {.mode = MODE_FIND_FS,
		       .name = "find_fs",
		       .outfile_required = true,
		       .function = &mode_find_fs},
		      {.mode = MODE_INFLATE_ZLIB_FS,
		       .name = "inflate_fs",
		       .outfile_required = true,
		       .function = &mode_inflate_fs},
		      {.mode = MODE_PARSE_FS,
		       .name = "parse_fs",
		       .outfile_required = false,
		       .function = &mode_parse_fs},
		      {.mode = MODE_EXTRACT_BOOTKERNEL,
		       .name = "extract_bootkernel",
		       .outfile_required = true,
		       .function = &mode_extract_bootkernel_from_inflated_fs},
		      {.mode = MODE_EXTRACT_BOOTKERNEL_FROM_NPK,
		       .name = "unpack_bootkernel_from_npk",
		       .outfile_required = true,
		       .function = &mode_unpack_bootkernel_from_npk},
		      {.mode = MODE_LAST,
		       .name = "",
		       .outfile_required = NULL,
		       .function = NULL}};

void usage(void)
{
	unsigned int i;
	i = 1;
	fprintf(stderr, "Usage:\n"
			"-i FILE, --infile=FILE\n"
			"[-o FILE, --outfile=FILE]\n"
			"[-a ACTION, --action=ACTION] "
			"where ACTION is one of the following:\n");
	for (; i < MODE_LAST - 1; i++) {
		fprintf(stderr, "%s, ", mode_map[i].name);
	}
	fprintf(stderr, "%s\n", mode_map[i].name);
	fprintf(stderr, "[-m @EPOCH, --mtime=@EPOCH]\n");
}

int main(int argc, char **argv)
{
	int c;
	char *infile_name;
	char *outfile_name;
	char *mtime_str;
	char *mtime_env;
	FILE *infile;
	FILE *outfile;

	static int verbose_flag;
	int option_index;

	bool outfile_required;

	enum npk_packer_mode packer_mode;

	infile_name = outfile_name = NULL;
	infile = outfile = NULL;
	packer_mode = MODE_UNSET;
	outfile_required = true;

	printf("NPK packer\n");

	if (argc < 2) {
		usage();
		return -1;
	}

	static struct option long_options[] = {
	    {"infile_name", required_argument, 0, 'i'},
	    {"outfile_name", required_argument, 0, 'o'},
	    {"action", required_argument, 0, 'a'},
	    {"mtime", required_argument, 0, 'm'},
	    {"verbose", no_argument, &verbose_flag, 1},
	    {0, 0, 0, 0}};

	option_index = 0;
	while ((c = getopt_long(argc, argv, "i:o:a:m:", long_options,
				&option_index)) != -1) {

		switch (c) {
		case 0:
			/* skip options with a flag */
			if (long_options[option_index].flag != 0)
				break;
			break;
		case 'a':
			/* walk mode map name */
			for (unsigned int i = 1; i < MODE_LAST; i++) {
				if (strcmp(optarg, mode_map[i].name) == 0) {
					packer_mode = i;
					outfile_required =
					    mode_map[i].outfile_required;
					break;
				}
			}
			if (packer_mode == MODE_UNSET) {
				printf("unknown action\n");
				usage();
				return -1;
			}
			break;
		case 'i':
			infile_name = optarg;
			break;
		case 'o':
			outfile_name = optarg;
			break;
		case 'm':
			mtime_str = optarg;
			break;
		case '?':
			usage();
			break;
		default:
			break;
			return -1;
		}
	}

	if (packer_mode == MODE_UNSET) {
		packer_mode = MODE_PACK_FILE_INTO_FS_INTO_NPK;
		outfile_required = true;
	}

	if (infile_name == NULL) {
		usage();
		printf("infile filename required\n");
		return -1;
	} else if (outfile_required == true && outfile_name == NULL) {
		usage();
		printf("outfile filename required for specified action\n");
		return -1;
	}

	printf("infile_name: %s\n", infile_name);

	infile = fopen(infile_name, "rb");
	if (!infile) {
		printf("Failed to open input file");
		return -1;
	}

	if (outfile_name != NULL) {
		printf("outfile_name: %s\n", outfile_name);
		outfile = fopen(outfile_name, "wb");
		if (!outfile) {
			printf("Failed to open output file");
			goto main_err;
		}
	}

	mtime = 0;

	/* allow a modification time to be specified */
	if (mtime_str != NULL) {
		if (mtime_str[0] != '@') {
			printf("mtime argument requires form: @EPOCH\n");
		} else {
			mtime_str = (char *)(mtime_str + 1);
			if ((mtime = (time_t)strtoll(mtime_str, NULL, 10)) <=
			    0) {
				printf("mtime error\n");
			}
		}
	}

	/* try SOURCE_DATE_EPOC env */
	if (mtime <= 0) {
		if ((mtime_env = getenv("SOURCE_DATE_EPOCH")) == NULL ||
		    (mtime = (time_t)strtoll(mtime_env, NULL, 10)) <= 0) {
		} else {
			printf("using SOURCE_DATE_EPOCH\n");
		}
	}

	if (mtime > 0) {
		printf("mtime to use: %s\n", ctime(&mtime));
	}

	static struct npk_packer_mode_param params;
	params.infile = infile;
	params.outfile = outfile;

	printf("mode name: %s\n", mode_map[packer_mode].name);

	mode_map[packer_mode].function(&params);

main_err:
	fclose(infile);
	if (outfile != NULL)
		fclose(outfile);
}
