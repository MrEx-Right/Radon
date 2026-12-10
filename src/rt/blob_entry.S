/*
 * Radon 2 — injection blob entry and header.
 *
 * The injector maps the blob, sets r12 = the target's original entry point
 * and rip = __rn2_blob_entry, leaving rsp exactly as the kernel built it
 * (argc, argv, envp, auxv). We run the fork server, then hand control to
 * the real _start with the untouched stack and rdx = 0 (no rtld_fini).
 */
	.section .blobhdr, "ax"
	.quad	0x424F4C42324E52	/* RN2_BLOB_MAGIC */
	.quad	__blob_mem_end		/* bytes to map */
	.quad	__rn2_blob_entry	/* entry offset */

	.text
	.globl	__rn2_blob_entry
	.hidden	__rn2_blob_entry
	.type	__rn2_blob_entry, @function
__rn2_blob_entry:
	movq	%rsp, %r13		/* callee-saved: original stack */
	movq	%rsp, %rdi
	andq	$-16, %rsp
	call	__rn2_blob_main
	movq	%r13, %rsp
	xorl	%edx, %edx
	xorl	%r13d, %r13d
	jmp	*%r12
	.size	__rn2_blob_entry, .-__rn2_blob_entry

	.section .note.GNU-stack,"",@progbits
