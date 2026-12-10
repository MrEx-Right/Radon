/*
 * Radon 2 — shared compile-time configuration.
 *
 * This header is included by every component: the fuzzer (rn2), the
 * compiler toolchain (rn2-cc / rn2-as) and the libc-free runtime that is
 * linked or injected into targets. It must stay freestanding-safe.
 */
#ifndef RN2_CONFIG_H
#define RN2_CONFIG_H

/* Edge coverage map used by source mode (rn2-cc). Block IDs emitted by
 * rn2-as are in [0, RN2_MAP_SIZE) and edges are (cur ^ prev>>1). */
#define RN2_MAP_BITS 16
#define RN2_MAP_SIZE (1u << RN2_MAP_BITS)

/* Fork server control (rn2 -> target) and status (target -> rn2) fds. */
#define RN2_FS_CTL_FD 198
#define RN2_FS_ST_FD 199

/* Environment handed from rn2 to the runtime inside the target. */
#define RN2_ENV_SHM "__RN2_SHM_ID"
#define RN2_ENV_TC_SHM "__RN2_TC_SHM_ID"
#define RN2_ENV_TRAP_SHM "__RN2_TRAP_SHM_ID"
#define RN2_ENV_PERSISTENT "__RN2_PERSISTENT"
#define RN2_ENV_DEFER "__RN2_DEFER"

/* Largest test case rn2 will ever produce. */
#define RN2_MAX_INPUT (1u << 20)

/* Shared-memory test case: [u32 len][u32 reserved][data...] */
#define RN2_TC_HDR 8u
#define RN2_TC_SHM_SIZE (RN2_MAX_INPUT + RN2_TC_HDR)

/* Markers embedded into targets by rn2.h macros and by the runtime; rn2
 * scans the target binary for them before launching it. */
#define RN2_MARK_RUNTIME "##RN2_RUNTIME_V2##"
#define RN2_MARK_PERSISTENT "##RN2_PERSISTENT##"
#define RN2_MARK_DEFER "##RN2_DEFER##"
#define RN2_MARK_SHM_TC "##RN2_SHM_TC##"

#endif
