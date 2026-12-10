#ifndef RN2_VERSION_H
#define RN2_VERSION_H

#define RN2_VERSION_BASE "2.0.0"

/* RN2_BUILD_SUFFIX is injected by the Makefile ("-dev+<hash>" for
 * development builds, empty for release builds). */
#ifndef RN2_BUILD_SUFFIX
#define RN2_BUILD_SUFFIX "-dev"
#endif

#define RN2_VERSION RN2_VERSION_BASE RN2_BUILD_SUFFIX

#endif
