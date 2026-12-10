/*
 * Radon 2 — AVX2 coverage map kernels.
 *
 * Coverage maps are mostly zeros; every kernel skips empty space 128 bytes
 * at a time and only drops to 32-byte granularity where something is set.
 * All sizes must be multiples of 128 (rn2 rounds every map up).
 *
 *   size_t   rn2_avx2_next_nonzero(const u8 *p, size_t off, size_t size)
 *   size_t   rn2_avx2_next_overlap(const u8 *a, const u8 *b, size_t off, size_t size)
 *   uint64_t rn2_avx2_count_nonzero(const u8 *p, size_t size)
 *   uint64_t rn2_avx2_count_non_ff(const u8 *p, size_t size)
 *   uint32_t rn2_avx2_hash(const u8 *p, size_t size)       (CRC32C, SSE4.2)
 *   int      rn2_cpu_has_avx2(void)
 *
 * next_* return the 32-byte aligned offset of the first chunk >= off that is
 * non-zero (resp. has (a & b) != 0), or size if there is none.
 */
	.text

/* ------------------------------------------------------------------ */
	.globl	rn2_avx2_next_nonzero
	.type	rn2_avx2_next_nonzero, @function
	.p2align 4
rn2_avx2_next_nonzero:
	movq	%rsi, %rax
.Lnz_head:				/* 32-byte steps until 128-aligned */
	cmpq	%rdx, %rax
	jae	.Lnz_none
	testq	$127, %rax
	jz	.Lnz_wide
	vmovdqu	(%rdi,%rax), %ymm0
	vptest	%ymm0, %ymm0
	jnz	.Lnz_done
	addq	$32, %rax
	jmp	.Lnz_head
.Lnz_wide:
	vmovdqu	(%rdi,%rax), %ymm0
	vpor	32(%rdi,%rax), %ymm0, %ymm0
	vpor	64(%rdi,%rax), %ymm0, %ymm0
	vpor	96(%rdi,%rax), %ymm0, %ymm0
	vptest	%ymm0, %ymm0
	jnz	.Lnz_narrow
	addq	$128, %rax
	cmpq	%rdx, %rax
	jb	.Lnz_wide
.Lnz_none:
	movq	%rdx, %rax
	vzeroupper
	ret
.Lnz_narrow:				/* a hit is guaranteed in these 128 bytes */
	vmovdqu	(%rdi,%rax), %ymm0
	vptest	%ymm0, %ymm0
	jnz	.Lnz_done
	addq	$32, %rax
	jmp	.Lnz_narrow
.Lnz_done:
	vzeroupper
	ret
	.size	rn2_avx2_next_nonzero, .-rn2_avx2_next_nonzero

/* ------------------------------------------------------------------ */
	.globl	rn2_avx2_next_overlap
	.type	rn2_avx2_next_overlap, @function
	.p2align 4
rn2_avx2_next_overlap:
	movq	%rdx, %rax		/* off */
.Lov_head:
	cmpq	%rcx, %rax
	jae	.Lov_none
	testq	$127, %rax
	jz	.Lov_wide
	vmovdqu	(%rdi,%rax), %ymm0
	vptest	(%rsi,%rax), %ymm0	/* ZF = ((a & b) == 0) */
	jnz	.Lov_done
	addq	$32, %rax
	jmp	.Lov_head
.Lov_wide:
	vmovdqu	(%rdi,%rax), %ymm0
	vmovdqu	32(%rdi,%rax), %ymm1
	vmovdqu	64(%rdi,%rax), %ymm2
	vmovdqu	96(%rdi,%rax), %ymm3
	vpand	(%rsi,%rax), %ymm0, %ymm0
	vpand	32(%rsi,%rax), %ymm1, %ymm1
	vpand	64(%rsi,%rax), %ymm2, %ymm2
	vpand	96(%rsi,%rax), %ymm3, %ymm3
	vpor	%ymm1, %ymm0, %ymm0
	vpor	%ymm3, %ymm2, %ymm2
	vpor	%ymm2, %ymm0, %ymm0
	vptest	%ymm0, %ymm0
	jnz	.Lov_narrow
	addq	$128, %rax
	cmpq	%rcx, %rax
	jb	.Lov_wide
.Lov_none:
	movq	%rcx, %rax
	vzeroupper
	ret
.Lov_narrow:
	vmovdqu	(%rdi,%rax), %ymm0
	vptest	(%rsi,%rax), %ymm0
	jnz	.Lov_done
	addq	$32, %rax
	jmp	.Lov_narrow
.Lov_done:
	vzeroupper
	ret
	.size	rn2_avx2_next_overlap, .-rn2_avx2_next_overlap

/* ------------------------------------------------------------------ */
	.globl	rn2_avx2_count_nonzero
	.type	rn2_avx2_count_nonzero, @function
	.p2align 4
rn2_avx2_count_nonzero:
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	vpxor	%ymm1, %ymm1, %ymm1
.Lcn_loop:
	cmpq	%rsi, %rcx
	jae	.Lcn_done
	vmovdqu	(%rdi,%rcx), %ymm0
	vptest	%ymm0, %ymm0
	jz	.Lcn_next
	vpcmpeqb %ymm1, %ymm0, %ymm0	/* 0xff where byte == 0 */
	vpmovmskb %ymm0, %edx
	notl	%edx
	popcntl	%edx, %edx
	addq	%rdx, %rax
.Lcn_next:
	addq	$32, %rcx
	jmp	.Lcn_loop
.Lcn_done:
	vzeroupper
	ret
	.size	rn2_avx2_count_nonzero, .-rn2_avx2_count_nonzero

/* ------------------------------------------------------------------ */
	.globl	rn2_avx2_count_non_ff
	.type	rn2_avx2_count_non_ff, @function
	.p2align 4
rn2_avx2_count_non_ff:
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	vpcmpeqb %ymm1, %ymm1, %ymm1	/* all ones */
.Lcf_loop:
	cmpq	%rsi, %rcx
	jae	.Lcf_done
	vmovdqu	(%rdi,%rcx), %ymm0
	vpcmpeqb %ymm1, %ymm0, %ymm0	/* 0xff where byte == 0xff */
	vpmovmskb %ymm0, %edx
	notl	%edx
	popcntl	%edx, %edx
	addq	%rdx, %rax
	addq	$32, %rcx
	jmp	.Lcf_loop
.Lcf_done:
	vzeroupper
	ret
	.size	rn2_avx2_count_non_ff, .-rn2_avx2_count_non_ff

/* ------------------------------------------------------------------ */
/* CRC32C over every non-zero 32-byte chunk, keyed by its offset, so the
 * hash depends on content and position but costs nothing for zeros. */
	.globl	rn2_avx2_hash
	.type	rn2_avx2_hash, @function
	.p2align 4
rn2_avx2_hash:
	movl	$0xffffffff, %eax
	xorl	%ecx, %ecx
.Lh_loop:
	cmpq	%rsi, %rcx
	jae	.Lh_done
	vmovdqu	(%rdi,%rcx), %ymm0
	vptest	%ymm0, %ymm0
	jz	.Lh_next
	crc32q	%rcx, %rax
	crc32q	(%rdi,%rcx), %rax
	crc32q	8(%rdi,%rcx), %rax
	crc32q	16(%rdi,%rcx), %rax
	crc32q	24(%rdi,%rcx), %rax
.Lh_next:
	addq	$32, %rcx
	jmp	.Lh_loop
.Lh_done:
	notl	%eax
	vzeroupper
	ret
	.size	rn2_avx2_hash, .-rn2_avx2_hash

/* ------------------------------------------------------------------ */
/* AVX2 + OS YMM state + SSE4.2 + POPCNT */
	.globl	rn2_cpu_has_avx2
	.type	rn2_cpu_has_avx2, @function
	.p2align 4
rn2_cpu_has_avx2:
	pushq	%rbx
	movl	$1, %eax
	xorl	%ecx, %ecx
	cpuid
	movl	%ecx, %r8d
	andl	$((1 << 20) | (1 << 23) | (1 << 27) | (1 << 28)), %r8d
	cmpl	$((1 << 20) | (1 << 23) | (1 << 27) | (1 << 28)), %r8d
	jne	.Lcpu_no
	xorl	%ecx, %ecx
	xgetbv
	andl	$6, %eax
	cmpl	$6, %eax
	jne	.Lcpu_no
	movl	$7, %eax
	xorl	%ecx, %ecx
	cpuid
	btl	$5, %ebx
	jnc	.Lcpu_no
	movl	$1, %eax
	popq	%rbx
	ret
.Lcpu_no:
	xorl	%eax, %eax
	popq	%rbx
	ret
	.size	rn2_cpu_has_avx2, .-rn2_cpu_has_avx2

	.section .note.GNU-stack,"",@progbits
