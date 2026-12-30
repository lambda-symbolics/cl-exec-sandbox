/*
 * Protect existing directories in one process and its descendants.
 *
 * Resolve names once, before publishing a credential.  FFS, GEFS and the
 * name cache authorize searches on the directory vnode.  The
 * cache can call us with its own locks held.  Never walk the file system
 * from a listener.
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
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>

MODULE(MODULE_CLASS_SECMODEL, exec_sandbox, NULL);

/* Each distinct credential owns one reference, regardless of LWP count. */
struct sandbox {
	unsigned int	refs;
	size_t		size;
	size_t		count;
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

static int
sandbox_vnode(kauth_cred_t cred, kauth_action_t action, void *cookie,
    void *vp, void *dvp, void *arg2, void *arg3)
{
	const struct sandbox *sb;
	size_t i;

	sb = kauth_cred_getdata(cred, sandbox_key);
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
	bool directory;

	mutex_enter(&files->fd_lock);
	last = files->fd_lastfile;
	mutex_exit(&files->fd_lock);
	for (fd = 0; fd <= last; fd++) {
		if (fd_getvnode(fd, &fp) != 0)
			continue;
		directory = fp->f_vnode->v_type == VDIR;
		fd_putvnode(fd);
		if (directory)
			return EBUSY;
	}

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
	supported = strcmp(name, MOUNT_FFS) == 0 || strcmp(name, "gefs") == 0;
	VOP_UNLOCK(vp);
	return supported;
}
/* Transfer the caller's reference only on success. */
static int
sandbox_publish(struct sandbox *sb)
{
	kauth_cred_t old, next;

	next = kauth_cred_alloc();
	proc_crmod_enter();
	old = curproc->p_cred;
	if (kauth_cred_getdata(old, sandbox_key) != NULL) {
		proc_crmod_leave(old, next, false);
		return EPERM;
	}
	kauth_cred_clone(old, next);
	kauth_cred_setdata(next, sandbox_key, sb);
	proc_crmod_leave(next, old, false);
	return 0;
}

/* ABI 1: a version byte followed by NUL-terminated absolute paths. */
static int
sandbox_install(const char *data, size_t len)
{
	struct sandbox *sb;
	struct vnode *vp;
	const char *end, *path;
	size_t count, size;
	int error;

	if (data[0] != 1 || data[len - 1] != '\0')
		return EINVAL;
	end = data + len;
	count = 0;
	for (path = data + 1; path < end; path += strlen(path) + 1) {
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
	for (path = data + 1; path < end; path += strlen(path) + 1) {
		error = namei_simple_kernel(path, NSM_FOLLOW_NOEMULROOT, &vp);
		if (error != 0)
			goto fail;
		sb->roots[sb->count++] = vp;
		if (vp->v_type != VDIR) {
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
	if (l == NULL || l != curlwp || namelen != 0 || oldp != NULL)
		return EINVAL;
	if (newp == NULL || newlen < 3)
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
	    "exec_sandbox", SYSCTL_DESCR("Deny directory traversal"),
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
