// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Host test of the .epass.hints support (no kernel: objects are loaded in
 * light-skeleton mode, bpf_object__gen_loader(), which makes no bpf()
 * system call).
 *
 *   hints_test records OBJ           one GENERALIZE record per instruction of
 *                                    every function, for every main program
 *                                    (text form of epass-tune --set-hints)
 *   hints_test check OBJ RECORDS     every record of a function a program
 *                                    calls is placed where that function's
 *                                    code lies in the linked program (found
 *                                    by matching the ELF symbol's code at the
 *                                    call targets), the others are dropped
 *   hints_test none OBJ              no program gets a record
 *   hints_test setinsns OBJ          bpf_program__set_insns() drops them
 *
 * Exit status 0 = pass.
 */
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

struct fn {
	char name[128];
	char sec[128];
	struct bpf_insn *insns;
	size_t cnt;
	int is_text;
};

static struct fn fns[256];
static int nfns;

/* function symbols of the object and their instructions as in the ELF file */
static int read_functions(const char *path)
{
	int fd = open(path, O_RDONLY);
	Elf *e;
	Elf_Scn *scn = NULL;
	size_t shstrndx;

	if (fd < 0 || elf_version(EV_CURRENT) == EV_NONE || !(e = elf_begin(fd, ELF_C_READ, NULL)) ||
	    elf_getshdrstrndx(e, &shstrndx))
		return -1;
	while ((scn = elf_nextscn(e, scn))) {
		GElf_Shdr sh;
		Elf_Data *d;

		gelf_getshdr(scn, &sh);
		if (sh.sh_type != SHT_SYMTAB)
			continue;
		d = elf_getdata(scn, NULL);
		for (size_t k = 0; k < sh.sh_size / sh.sh_entsize; k++) {
			GElf_Sym s;
			GElf_Shdr th;
			Elf_Scn *ts;
			Elf_Data *td;
			struct fn *f;

			gelf_getsym(d, k, &s);
			if (GELF_ST_TYPE(s.st_info) != STT_FUNC || !s.st_size || nfns == 256)
				continue;
			ts = elf_getscn(e, s.st_shndx);
			gelf_getshdr(ts, &th);
			td = elf_getdata(ts, NULL);
			f = &fns[nfns++];
			snprintf(f->name, sizeof(f->name), "%s", elf_strptr(e, sh.sh_link, s.st_name));
			snprintf(f->sec, sizeof(f->sec), "%s", elf_strptr(e, shstrndx, th.sh_name));
			f->is_text = !strcmp(f->sec, ".text");
			f->cnt = s.st_size / 8;
			f->insns = malloc(s.st_size);
			memcpy(f->insns, (char *)td->d_buf + s.st_value, s.st_size);
		}
	}
	elf_end(e);
	close(fd);
	return 0;
}

static int is_second_half(const struct fn *f, size_t off)
{
	return off && f->insns[off - 1].code == (BPF_LD | BPF_IMM | BPF_DW);
}

static struct bpf_object *load(const char *path)
{
	LIBBPF_OPTS(gen_loader_opts, gl);
	struct bpf_object *obj = bpf_object__open_file(path, NULL);

	if (!obj) {
		fprintf(stderr, "FAIL: %s does not open: %d\n", path, -errno);
		exit(1);
	}
	if (bpf_object__gen_loader(obj, &gl) || bpf_object__load(obj)) {
		fprintf(stderr, "FAIL: %s: light-skeleton load failed\n", path);
		exit(1);
	}
	return obj;
}

static int records(const char *path)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p;

	if (!obj || read_functions(path))
		return 1;
	bpf_object__for_each_program(p, obj) {
		for (int k = 0; k < nfns; k++) {
			const struct fn *f = &fns[k];

			if (!f->is_text && strcmp(f->name, bpf_program__name(p)))
				continue;
			for (size_t off = 0; off < f->cnt; off++) {
				const struct bpf_insn *x = &f->insns[off];

				/* an ld_imm64 changes its source register when relocated */
				if (is_second_half(f, off) || x->code == (BPF_LD | BPF_IMM | BPF_DW))
					continue;
				printf("%s\t%s\t%zu\tgeneralize\tr1\t0\t18446744073709551615\t-9223372036854775808\t9223372036854775807\t0x%02x/%u/%u\n",
				       bpf_program__name(p), f->name, off, x->code, x->dst_reg, x->src_reg);
			}
		}
	}
	bpf_object__close(obj);
	return 0;
}

/* does @f's code sit at @at of the linked program (opcode, registers, offset)? */
static int same_code(const struct fn *f, const struct bpf_insn *in, size_t cnt, size_t at)
{
	if (at + f->cnt > cnt)
		return 0;
	for (size_t k = 0; k < f->cnt; k++) {
		const struct bpf_insn *x = &f->insns[k], *y = &in[at + k];

		/* libbpf relocates ld_imm64: the source register says what it refers to */
		if (x->code != y->code || x->dst_reg != y->dst_reg ||
		    (x->code != (BPF_LD | BPF_IMM | BPF_DW) && (x->src_reg != y->src_reg || x->off != y->off)))
			return 0;
	}
	return 1;
}

static int check(const char *path, const char *recpath)
{
	struct bpf_object *obj;
	struct bpf_program *p;
	int bad = 0, total = 0;

	if (read_functions(path))
		return 1;
	obj = load(path);
	bpf_object__for_each_program(p, obj) {
		const struct bpf_insn *in = bpf_program__insns(p);
		size_t cnt = bpf_program__insn_cnt(p);
		__u32 nh = 0, want = 0, nstart = 0, starts[64];
		const struct bpf_hint_info *h = bpf_program__hint_info(p, &nh);

		/* function starts of the linked program, found from its own code: 0 and
		 * the targets of bpf-to-bpf calls and function references
		 */
		starts[nstart++] = 0;
		for (size_t i = 0; i < cnt; i++) {
			int call = in[i].code == (BPF_JMP | BPF_CALL) && in[i].src_reg == BPF_PSEUDO_CALL;
			int ref = in[i].code == (BPF_LD | BPF_IMM | BPF_DW) && in[i].src_reg == BPF_PSEUDO_FUNC;
			__u32 t = i + in[i].imm + 1, k;

			if ((call || ref) && nstart < 64) {
				for (k = 0; k < nstart && starts[k] != t; k++)
					;
				if (k == nstart)
					starts[nstart++] = t;
			}
			if (in[i].code == (BPF_LD | BPF_IMM | BPF_DW))
				i++;
		}
		for (__u32 k = 0; k < nstart; k++) {
			const struct fn *f = NULL;
			int matches = 0;

			/* which symbol's code is there (the entry function: the program's own) */
			for (int j = 0; j < nfns; j++) {
				if (k == 0 ? strcmp(fns[j].name, bpf_program__name(p)) : !fns[j].is_text)
					continue;
				if (same_code(&fns[j], in, cnt, starts[k])) {
					f = &fns[j];
					matches++;
				}
			}
			if (matches != 1) {
				fprintf(stderr, "FAIL: %s: %d symbols match the code at %u\n", bpf_program__name(p), matches, starts[k]);
				bad++;
				continue;
			}
			for (size_t off = 0; off < f->cnt; off++) {
				__u32 at = starts[k] + off, j;

				if (is_second_half(f, off) || f->insns[off].code == (BPF_LD | BPF_IMM | BPF_DW))
					continue;
				want++;
				for (j = 0; j < nh && h[j].insn_off != at; j++)
					;
				if (j == nh) {
					fprintf(stderr, "FAIL: %s: %s+%zu: no record at %u\n", bpf_program__name(p), f->name, off, at);
					bad++;
				}
			}
			printf("%s: %s at %u\n", bpf_program__name(p), f->name, starts[k]);
		}
		if (nh != want) {
			fprintf(stderr, "FAIL: %s: %u records placed, %u expected\n", bpf_program__name(p), nh, want);
			bad++;
		}
		printf("%s: %u functions, %u records placed\n", bpf_program__name(p), nstart, nh);
		total += nh;
	}
	bpf_object__close(obj);
	(void)recpath;
	printf("%s: %d records, %d failures\n", bad ? "FAIL" : "PASS", total, bad);
	return bad != 0;
}

static int none(const char *path)
{
	struct bpf_object *obj = load(path);
	struct bpf_program *p;
	int bad = 0;

	bpf_object__for_each_program(p, obj) {
		__u32 n = 0;

		bpf_program__hint_info(p, &n);
		bad += n != 0;
	}
	bpf_object__close(obj);
	printf("%s: no records expected\n", bad ? "FAIL" : "PASS");
	return bad != 0;
}

static int setinsns(const char *path)
{
	LIBBPF_OPTS(gen_loader_opts, gl);
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p;
	int bad = 0;

	if (!obj || bpf_object__gen_loader(obj, &gl) || bpf_object__prepare(obj))
		return 1;
	bpf_object__for_each_program(p, obj) {
		size_t n = bpf_program__insn_cnt(p);
		struct bpf_insn *c = malloc(n * sizeof(*c));

		memcpy(c, bpf_program__insns(p), n * sizeof(*c));
		bpf_program__set_insns(p, c, n);
		free(c);
	}
	if (bpf_object__load(obj))
		return 1;
	bpf_object__for_each_program(p, obj) {
		__u32 n = 0;

		bpf_program__hint_info(p, &n);
		bad += n != 0;
	}
	bpf_object__close(obj);
	printf("%s: bpf_program__set_insns drops the records\n", bad ? "FAIL" : "PASS");
	return bad != 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "records"))
		return records(argv[2]);
	if (argc == 4 && !strcmp(argv[1], "check"))
		return check(argv[2], argv[3]);
	if (argc == 3 && !strcmp(argv[1], "none"))
		return none(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "setinsns"))
		return setinsns(argv[2]);
	fprintf(stderr, "usage: hints_test records|check|none|setinsns OBJ [RECORDS]\n");
	return 2;
}
