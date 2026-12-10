/*
 * Radon 2 runtime — raw Linux x86_64 syscall layer.
 *
 * The runtime that lives inside targets never calls into libc for its own
 * work; every kernel interaction goes through these stubs.
 */
	.text

/* long __rn2_sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) */
	.globl	__rn2_sys6
	.hidden	__rn2_sys6
	.type	__rn2_sys6, @function
	.p2align 4
__rn2_sys6:
	movq	%rdi, %rax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %r10
	movq	%r9, %r8
	movq	8(%rsp), %r9
	syscall
	ret
	.size	__rn2_sys6, .-__rn2_sys6

/* Signal trampoline handed to the kernel as sa_restorer. */
	.globl	__rn2_sigreturn
	.hidden	__rn2_sigreturn
	.type	__rn2_sigreturn, @function
	.p2align 4
__rn2_sigreturn:
	movl	$15, %eax		/* rt_sigreturn */
	syscall
	hlt
	.size	__rn2_sigreturn, .-__rn2_sigreturn

	.section .note.GNU-stack,"",@progbits
