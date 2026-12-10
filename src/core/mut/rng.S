/*
 * Radon 2 — xoshiro256** PRNG and unbiased-enough range reduction.
 * Hot path of every mutation; System V AMD64 ABI, no stack frame.
 *
 *   uint64_t rn2_rng_next(rn2_rng_t *st)
 *   uint64_t rn2_rng_below(rn2_rng_t *st, uint64_t n)   -> [0, n)
 */
	.text

	.globl	rn2_rng_next
	.type	rn2_rng_next, @function
	.p2align 4
rn2_rng_next:
	movq	8(%rdi), %rdx		/* s1 */
	leaq	(%rdx,%rdx,4), %rax	/* s1 * 5 */
	rolq	$7, %rax
	leaq	(%rax,%rax,8), %rax	/* result = rotl(s1*5, 7) * 9 */
	movq	%rdx, %rcx
	shlq	$17, %rcx		/* t = s1 << 17 */
	movq	(%rdi), %rsi		/* s0 */
	movq	16(%rdi), %r8		/* s2 */
	movq	24(%rdi), %r9		/* s3 */
	xorq	%rsi, %r8		/* s2 ^= s0 */
	xorq	%rdx, %r9		/* s3 ^= s1 */
	xorq	%r8, %rdx		/* s1 ^= s2 */
	xorq	%r9, %rsi		/* s0 ^= s3 */
	xorq	%rcx, %r8		/* s2 ^= t */
	rolq	$45, %r9		/* s3 = rotl(s3, 45) */
	movq	%rsi, (%rdi)
	movq	%rdx, 8(%rdi)
	movq	%r8, 16(%rdi)
	movq	%r9, 24(%rdi)
	ret
	.size	rn2_rng_next, .-rn2_rng_next

	.globl	rn2_rng_below
	.type	rn2_rng_below, @function
	.p2align 4
rn2_rng_below:
	pushq	%rsi
	call	rn2_rng_next
	popq	%rcx
	mulq	%rcx			/* rdx:rax = r * n */
	movq	%rdx, %rax		/* high half: floor(r * n / 2^64) */
	ret
	.size	rn2_rng_below, .-rn2_rng_below

	.section .note.GNU-stack,"",@progbits
