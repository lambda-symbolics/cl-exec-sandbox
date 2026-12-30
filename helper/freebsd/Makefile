KMOD=	mac_exec_sandbox
SRCS=	mac_exec_sandbox.c vnode_if.h cache_layout.h
CLEANFILES+=	cache_layout.h

.include <bsd.kmod.mk>

# Use the name cache layout of the target kernel. A vnode can already be
# locked in a MAC hook, so we cannot use the locking fallback in vn_fullpath.
cache_layout.h: ${SYSDIR}/kern/vfs_cache.c
	awk '/^struct[[:space:]]+(namecache|negstate)[[:space:]]*\{/,/^};/; \
	    /^\#define[[:space:]]+NCF_(ISDOTDOT|INVALID|WIP|NEGATIVE)[[:space:]]/' \
	    ${.ALLSRC} > ${.TARGET}
