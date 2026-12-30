/*
 * Apply directory exclusions and command restrictions to a credential.
 * Resolve policy names before publication.  Never call namei or acquire
 * vnode locks from a listener.  The name cache itself authorizes searches.
 */

#include <sys/param.h>
#include <sys/atomic.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kauth.h>
#include <sys/kmem.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>

MODULE(MODULE_CLASS_SECMODEL, exec_sandbox, NULL);

/* Each distinct credential owns one reference, regardless of LWP count. */
struct sandbox {
	unsigned int	refs;
	size_t		size;
	size_t		count;
	struct sandbox	*inherited;
	bool		command;
	bool		isolated;
	size_t		writable;
	struct vnode	*nullvp;
	struct vnode	*roots[];
};

static kauth_key_t sandbox_key;
static bool ready;

static void
sandbox_release(struct sandbox *sb)
{
	size_t i;

	if (atomic_dec_uint_nv(&sb->refs) != 0)
		return;

	/* Credential destruction may run under a process or vnode lock. */
	for (i = 0; i < sb->count; i++)
		vrele_async(sb->roots[i]);
	if (sb->nullvp != NULL)
		vrele_async(sb->nullvp);
	if (sb->inherited != NULL)
		sandbox_release(sb->inherited);
	kmem_free(sb, sb->size);
}

/* Fork shares the credential.  Only a copy needs a new reference. */
static int
sandbox_cred(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *arg0, void *arg1, void *arg2, void *arg3)
{
	struct sandbox *sb;

	switch (action) {
	case KAUTH_CRED_COPY:
		sb = kauth_cred_getdata(cred, sandbox_key);
		if (sb != NULL) {
			atomic_inc_uint(&sb->refs);
			kauth_cred_setdata(arg0, sandbox_key, sb);
		}
		break;
	case KAUTH_CRED_FREE:
		sb = kauth_cred_getdata(cred, sandbox_key);
		if (sb != NULL)
			sandbox_release(sb);
		break;
	}

	/* Credential notifications require success, unlike access checks. */
	return KAUTH_RESULT_ALLOW;
}

/*
 * Consult only cached parent edges.  cache_revlookup takes a reference
 * without locking the parent.  Do not ask it to authorize a search: that
 * would re-enter kauth.  A miss, a busy parent or a mount boundary ends
 * the proof.  The caller holds a reference to the starting vnode.
 */
static bool
sandbox_writable(const struct sandbox *sb, struct vnode *vp)
{
	struct vnode *parent;
	size_t i, depth;
	bool writable = false;

	if (vp == NULL || (vp->v_type != VDIR && vp->v_type != VREG &&
	    vp->v_type != VLNK && vp->v_type != VFIFO))
		return false;

	/* Each edge consumes at least one byte of a legal pathname. */
	for (depth = 0; depth < PATH_MAX; depth++) {
		for (i = sb->writable; i < sb->count; i++) {
			if (vp == sb->roots[i])
				goto out;
		}
		for (i = 0; i < sb->writable; i++) {
			if (vp == sb->roots[i]) {
				writable = true;
				goto out;
			}
		}
		if (cache_revlookup(vp, &parent, NULL, NULL, false, 0) != 0)
			break;
		if (depth != 0)
			vrele_async(vp);
		vp = parent;
	}
out:
	if (depth != 0)
		vrele_async(vp);
	return writable;
}

/*
 * In a non-sticky directory unlink and rmdir may check only VWRITE on
 * the parent.  In a metadata parent allow only native calls that cannot
 * remove an entry without a further check on the victim.  genfs checks
 * both source and replacement vnodes on rename.
 */
static bool
sandbox_safe_operation(void)
{
	const struct sysent *call = curlwp->l_sysent;

	return call == &sysent[SYS_open] || call == &sysent[SYS_openat] ||
	    call == &sysent[SYS_access] || call == &sysent[SYS_faccessat] ||
	    call == &sysent[SYS_mkdir] || call == &sysent[SYS_mkdirat] ||
	    call == &sysent[SYS_link] || call == &sysent[SYS_linkat] ||
	    call == &sysent[SYS_symlink] || call == &sysent[SYS_symlinkat] ||
	    call == &sysent[SYS_mkfifo] || call == &sysent[SYS_mkfifoat] ||
	    call == &sysent[SYS_rename] || call == &sysent[SYS_renameat] ||
	    call == &sysent[SYS___posix_rename];
}
/*
 * A create check names only the parent.  The launcher reserves absent
 * metadata names with empty directories.  Deny removal or replacement
 * of any anchor, even if its parent is writable.  Refuse directory
 * mutations if a reservation has disappeared since launch.
 */
static bool
sandbox_directory(const struct sandbox *sb, struct vnode *dir)
{
	struct vnode *parent;
	size_t i;

	if (!sandbox_writable(sb, dir))
		return false;
	for (i = sb->writable; i < sb->count; i++) {
		if (cache_revlookup(sb->roots[i], &parent, NULL, NULL,
		    false, 0) != 0)
			return false;
		if (parent == dir && !sandbox_safe_operation()) {
			vrele_async(parent);
			return false;
		}
		vrele_async(parent);
	}
	return true;
}

static bool
sandbox_permit(const struct sandbox *sb, kauth_action_t action,
    struct vnode *vp, struct vnode *dvp)
{
	size_t i;

	/* Fast-path lookups may already hold name cache locks. */
	action &= ~(KAUTH_VNODE_READ_DATA | KAUTH_VNODE_EXECUTE |
	    KAUTH_VNODE_READ_TIMES | KAUTH_VNODE_READ_FLAGS |
	    KAUTH_VNODE_READ_SYSFLAGS | KAUTH_VNODE_READ_SECURITY |
	    KAUTH_VNODE_READ_ATTRIBUTES | KAUTH_VNODE_READ_EXTATTRIBUTES |
	    KAUTH_VNODE_IS_EXEC | KAUTH_VNODE_HAS_SYSFLAGS | KAUTH_VNODE_ACCESS);
	if (action == 0)
		return true;
	if (action & (KAUTH_VNODE_DELETE | KAUTH_VNODE_RENAME)) {
		if (vp == NULL && (action & KAUTH_VNODE_DELETE))
			return false;
		for (i = 0; i < sb->count; i++) {
			if (vp == sb->roots[i])
				return false;
		}
		return sandbox_directory(sb, dvp);
	}
	if (vp == NULL)
		return false;
	if (vp == sb->nullvp)
		return (action & ~(KAUTH_VNODE_WRITE_DATA |
		    KAUTH_VNODE_APPEND_DATA)) == 0;
	if (vp->v_type == VDIR)
		return sandbox_directory(sb, vp);
	return sandbox_writable(sb, vp);
}

static int
sandbox_network(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *request, void *arg1, void *arg2, void *arg3)
{
	const struct sandbox *sb;

	if (action != KAUTH_NETWORK_SOCKET ||
	    request != KAUTH_ARG(KAUTH_REQ_NETWORK_SOCKET_OPEN))
		return KAUTH_RESULT_DEFER;
	sb = kauth_cred_getdata(cred, sandbox_key);
	if (sb != NULL && sb->isolated)
		return KAUTH_RESULT_DENY;
	return KAUTH_RESULT_DEFER;
}
static int
sandbox_vnode(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *vp, void *dvp, void *arg2, void *arg3)
{
	const struct sandbox *sb;
	size_t i;

	sb = kauth_cred_getdata(cred, sandbox_key);
	if (sb != NULL && sb->command) {
		if (!sandbox_permit(sb, action, vp, dvp))
			return KAUTH_RESULT_DENY;
		sb = sb->inherited;
	}
	if (sb == NULL)
		return KAUTH_RESULT_DEFER;
	for (i = 0; i < sb->count; i++) {
		if (vp == sb->roots[i] || dvp == sb->roots[i])
			return KAUTH_RESULT_DENY;
	}
	return KAUTH_RESULT_DEFER;
}

static int
sandbox_process(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *arg0, void *arg1, void *arg2, void *arg3)
{

	switch (action) {
	case KAUTH_PROCESS_PTRACE:
	case KAUTH_PROCESS_KTRACE:
	case KAUTH_PROCESS_PROCFS:
		if (kauth_cred_getdata(cred, sandbox_key) != NULL)
			return KAUTH_RESULT_DENY;
		break;
	}
	return KAUTH_RESULT_DEFER;
}

static int
sandbox_system(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *arg0, void *arg1, void *arg2, void *arg3)
{

	switch (action) {
	case KAUTH_SYSTEM_CHROOT:
	case KAUTH_SYSTEM_FILEHANDLE:
	case KAUTH_SYSTEM_MODULE:
	case KAUTH_SYSTEM_MOUNT:
		if (kauth_cred_getdata(cred, sandbox_key) != NULL)
			return KAUTH_RESULT_DENY;
		break;
	}
	return KAUTH_RESULT_DEFER;
}

/*
 * A relative lookup can start below a protected root.  Require a trusted
 * startup phase with a stable cwd and descriptor table.  Reject directory
 * descriptors rather than trying to revoke them after publication.
 */
static int
sandbox_check_start(const struct sandbox *sb)
{
	struct cwdinfo *cwd = curproc->p_cwdi;
	struct filedesc *files = curproc->p_fd;
	struct file *fp;
	struct vnode *dir;
	int fd, last;
	size_t i;
	bool unsafe;

	mutex_enter(&files->fd_lock);
	last = files->fd_lastfile;
	mutex_exit(&files->fd_lock);
	for (fd = 0; fd <= last; fd++) {
		fp = fd_getfile(fd);
		if (fp == NULL)
			continue;
		unsafe = fp->f_type == DTYPE_VNODE &&
		    fp->f_vnode->v_type == VDIR;
		if (sb->command && (fd > 2 || fp->f_type == DTYPE_SOCKET))
			unsafe = true;
		fd_putfile(fd);
		if (unsafe)
			return EBUSY;
	}

	if (sb->command)
		return 0;
	rw_enter(&cwd->cwdi_lock, RW_READER);
	dir = cwd->cwdi_cdir;
	vref(dir);
	rw_exit(&cwd->cwdi_lock);
	for (i = 0; i < sb->count; i++) {
		if (vn_isunder(dir, sb->roots[i], curlwp)) {
			vrele(dir);
			return EACCES;
		}
	}
	vrele(dir);
	return 0;
}

/* GEFS uses VT_NON.  Match the file system, not the vnode tag. */
static bool
sandbox_supported(struct vnode *vp)
{
	const char *name;
	bool supported;

	if (vp == rootvnode || vn_lock(vp, LK_SHARED) != 0)
		return false;
	name = vp->v_mount->mnt_op->vfs_name;
	supported = strcmp(name, MOUNT_FFS) == 0 ||
	    strcmp(name, MOUNT_TMPFS) == 0 || strcmp(name, "gefs") == 0;
	VOP_UNLOCK(vp);
	return supported;
}

/* Transfer the caller's reference only on success. */
static int
sandbox_publish(struct sandbox *sb)
{
	kauth_cred_t old, next;
	struct sandbox *prior;

	next = kauth_cred_alloc();
	proc_crmod_enter();
	old = curproc->p_cred;
	prior = kauth_cred_getdata(old, sandbox_key);
	if (prior != NULL && (!sb->command || prior->command)) {
		proc_crmod_leave(old, next, false);
		return EPERM;
	}
	kauth_cred_clone(old, next);
	/* Transfer the reference acquired by KAUTH_CRED_COPY. */
	sb->inherited = prior;
	kauth_cred_setdata(next, sandbox_key, sb);
	proc_crmod_leave(next, old, false);
	return 0;
}

/*
 * ABI 1 lists denied directories.  ABI 2 starts with '-' (isolated) or
 * '+' (network enabled), then writable roots and read-only anchors.
 * Each rule is a mode byte and a NUL-terminated absolute path.
 */
static int
sandbox_install(const char *data, size_t len)
{
	struct sandbox *sb;
	struct vnode *vp;
	const char *end, *path;
	size_t count, size;
	int error;
	bool command = data[0] == '-' || data[0] == '+';
	bool readonly = false;

	if ((!command && data[0] != 1) || data[len - 1] != '\0')
		return EINVAL;
	end = data + len;
	count = 0;
	for (path = data + 1; path < end; path += strlen(path) + 1) {
		if (command) {
			if (*path == 'r')
				readonly = true;
			else if (*path != 'w' || readonly)
				return EINVAL;
			path++;
		}
		if (*path != '/')
			return EINVAL;
		/* pathbuf_create requires a string that fits in PATH_MAX. */
		if (strlen(path) >= PATH_MAX)
			return ENAMETOOLONG;
		count++;
	}
	if (count > (ARG_MAX - sizeof(*sb)) / sizeof(*sb->roots))
		return E2BIG;
	size = sizeof(*sb) + count * sizeof(*sb->roots);
	sb = kmem_zalloc(size, KM_SLEEP);
	sb->size = size;
	sb->refs = 1;
	sb->command = command;
	sb->isolated = data[0] == '-';
	if (command) {
		error = namei_simple_kernel("/dev/null", NSM_NOFOLLOW_NOEMULROOT,
		    &sb->nullvp);
		if (error != 0)
			goto fail;
		if (sb->nullvp->v_type != VCHR) {
			error = ENXIO;
			goto fail;
		}
	}
	for (path = data + 1; path < end; path += strlen(path) + 1) {
		if (command && *path++ == 'w')
			sb->writable++;
		error = namei_simple_kernel(path, command ?
		    NSM_NOFOLLOW_NOEMULROOT : NSM_FOLLOW_NOEMULROOT, &vp);
		if (error != 0)
			goto fail;
		sb->roots[sb->count++] = vp;
		if (vp->v_type != VDIR && !(command &&
		    sb->count > sb->writable && vp->v_type == VREG)) {
			error = ENOTDIR;
			goto fail;
		}
		if (!sandbox_supported(vp)) {
			error = EOPNOTSUPP;
			goto fail;
		}
	}
	error = sandbox_check_start(sb);
	if (error == 0)
		error = sandbox_publish(sb);
	if (error == 0)
		return 0;
fail:
	sandbox_release(sb);
	return error;
}

static int
sandbox_sysctl(SYSCTLFN_ARGS)
{
	char *data;
	int error;

	if (!atomic_load_acquire(&ready))
		return ENXIO;
	if (l == NULL || l != curlwp || namelen != 0)
		return EINVAL;
	if (newp == NULL) {
		struct sysctlnode node = *rnode;
		uint8_t version = 2;

		node.sysctl_data = &version;
		node.sysctl_size = sizeof(version);
		return sysctl_lookup(SYSCTLFN_CALL(&node));
	}
	if (oldp != NULL || newlen < 3)
		return EINVAL;
	if (newlen > ARG_MAX)
		return E2BIG;

	/* Name lookup may sleep.  The node lives until reboot. */
	sysctl_unlock();
	data = kmem_alloc(newlen, KM_SLEEP);
	error = copyin(newp, data, newlen);
	if (error == 0)
		error = sandbox_install(data, newlen);
	kmem_free(data, newlen);
	sysctl_relock();
	return error;
}

static int
exec_sandbox_modcmd(modcmd_t cmd, void *arg)
{
	int error;

	switch (cmd) {
	case MODULE_CMD_INIT:
		break;
	case MODULE_CMD_FINI:
	case MODULE_CMD_AUTOUNLOAD:
		/* Neither listeners nor credential data can outlive our code. */
		return EBUSY;
	default:
		return ENOTTY;
	}

	error = kauth_register_key(NULL, &sandbox_key);
	if (error != 0)
		return error;
	error = sysctl_createv(NULL, 0, NULL, NULL,
	    CTLFLAG_READWRITE | CTLFLAG_ANYWRITE, CTLTYPE_STRUCT,
	    "exec_sandbox", SYSCTL_DESCR("Install process restrictions"),
	    sandbox_sysctl, 0, NULL, 0, CTL_SECURITY, CTL_CREATE, CTL_EOL);
	if (error != 0) {
		kauth_deregister_key(sandbox_key);
		return error;
	}

	/*
	 * The scopes are built in.  Never publish the interface if a scope
	 * is missing.  We cannot detach callbacks while kauth walks them.
	 */
	if (kauth_listen_scope(KAUTH_SCOPE_CRED,
	    sandbox_cred, NULL) == NULL ||
	    kauth_listen_scope(KAUTH_SCOPE_VNODE,
	    sandbox_vnode, NULL) == NULL ||
	    kauth_listen_scope(KAUTH_SCOPE_NETWORK,
	    sandbox_network, NULL) == NULL ||
	    kauth_listen_scope(KAUTH_SCOPE_PROCESS,
	    sandbox_process, NULL) == NULL ||
	    kauth_listen_scope(KAUTH_SCOPE_SYSTEM,
	    sandbox_system, NULL) == NULL) {
		aprint_error("exec_sandbox: missing kauth scope, disabled\n");
	} else {
		atomic_store_release(&ready, true);
	}
	return 0;
}
