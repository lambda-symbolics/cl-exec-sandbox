/* FreeBSD MAC policy for cl-exec-sandbox. See README.org for installation. */
#include <sys/param.h>
#include <ck_queue.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/smr.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/syscall.h>
#include <sys/sysent.h>
#include <sys/vnode.h>
#include <security/mac/mac_policy.h>

#include "cache_layout.h"

VFS_SMR_DECLARE;
static MALLOC_DEFINE(M_SANDBOX, "exec_sandbox", "cl-exec-sandbox policies");
static int slot;

/*
 * A credential owns the head of an immutable chain.  Each layer owns its
 * parent.  An operation must pass every layer, even after a credential change.
 */
struct policy {
	struct policy	*parent;
	volatile u_int	refs;
	size_t		size;
	size_t		total;
	bool		isolated;
	char		data[];
};

enum operation {
	TRAVERSE,
	READ_PATH,
	WRITE_PATH,
	CHANGE_NAME
};

static struct policy *
policy_of(struct label *label)
{

	if (label == NULL)
		return (NULL);
	return ((struct policy *)mac_label_get(label, slot));
}

static struct policy *
sandbox(struct ucred *cred)
{

	if (cred == NOCRED || cred == FSCRED)
		return (NULL);
	return (policy_of(cred->cr_label));
}

static void
init_label(struct label *label)
{

	mac_label_set(label, slot, 0);
}

static void
copy_label(struct label *from, struct label *to)
{
	struct policy *policy;

	policy = policy_of(from);
	if (policy != NULL) {
		refcount_acquire(&policy->refs);
		mac_label_set(to, slot, (intptr_t)policy);
	}
}

static void
destroy_label(struct label *label)
{
	struct policy *parent, *policy;

	policy = policy_of(label);
	while (policy != NULL && refcount_release(&policy->refs)) {
		parent = policy->parent;
		free(policy, M_SANDBOX);
		policy = parent;
	}
}

/*
 * The network byte is '+' for normal access or '-' for isolation.  Each
 * rule consists of an access byte and a NUL-terminated absolute path.
 * Check the final terminator before following any of the strings.
 */
static int
validate(const struct policy *policy)
{
	const char *end, *path, *rule;
	size_t n;

	end = policy->data + policy->size;
	if ((policy->data[0] != '+' && policy->data[0] != '-') ||
	    end[-1] != '\0')
		return (EINVAL);
	for (rule = policy->data + 1; rule < end; rule = path + n + 1) {
		if (*rule == '\0' || strchr("rwdm", *rule) == NULL ||
		    rule[1] != '/')
			return (EINVAL);
		path = rule + 1;
		n = strlen(path);
		if (n >= MAXPATHLEN)
			return (ENAMETOOLONG);
		if (n == 1)
			continue;
		if (path[n - 1] == '/' || strstr(path, "//") != NULL ||
		    strstr(path, "/./") != NULL ||
		    strstr(path, "/../") != NULL ||
		    strcmp(path + n - 2, "/.") == 0 ||
		    (n >= 3 && strcmp(path + n - 3, "/..") == 0))
			return (EINVAL);
	}
	return (0);
}

static int
install(struct thread *td, int size, void *argument)
{
	struct policy *policy;
	struct proc *p;
	struct pwd *pwd;
	struct ucred *next, *old;
	int error;
	bool global_root;

	pwd = pwd_hold(td);
	global_root = pwd->pwd_rdir == rootvnode;
	pwd_drop(pwd);
	if (!global_root)
		return (EOPNOTSUPP);
	if (size == 0)
		return (0);	/* Probe without changing credentials. */
	if (size < 4)
		return (EINVAL);
	if ((size_t)size > ARG_MAX - sizeof(*policy))
		return (E2BIG);

	policy = malloc(sizeof(*policy) + size, M_SANDBOX, M_NOWAIT);
	if (policy == NULL)
		return (ENOMEM);
	policy->size = size;
	policy->total = sizeof(*policy) + size;
	refcount_init(&policy->refs, 1);
	error = copyin(argument, policy->data, size);
	if (error == 0)
		error = validate(policy);
	if (error != 0) {
		free(policy, M_SANDBOX);
		return (error);
	}
	policy->isolated = policy->data[0] == '-';

	p = td->td_proc;
	next = crget();
	PROC_LOCK(p);
	old = crcopysafe(p, next);
	policy->parent = sandbox(next);
	if (policy->parent != NULL) {
		policy->total += policy->parent->total;
		policy->isolated |= policy->parent->isolated;
	}
	if (policy->total > ARG_MAX) {
		PROC_UNLOCK(p);
		crfree(next);
		free(policy, M_SANDBOX);
		return (E2BIG);
	}
	/* Transfer the reference from copy_label to the new layer. */
	mac_label_set(next->cr_label, slot, (intptr_t)policy);
	p->p_flag2 |= P2_NO_NEW_PRIVS;
	proc_set_cred(p, next);
	PROC_UNLOCK(p);
	crfree(old);
	return (0);
}

/*
 * MAC can call us with a locked vnode.  The vn_fullpath fallback would
 * acquire vnode locks recursively.  Follow vn_fullpath_any_smr instead,
 * and reject a cache miss or a concurrent change without retrying.
 */
static const char *
cached_path(struct vnode *vp, const struct componentname *cnp, char *buf)
{
	struct namecache *entry;
	struct mount *mp;
	struct vnode *parent;
	char *out;
	seqc_t next, seq;

	out = buf + MAXPATHLEN - 1;
	*out = '\0';
	if (cnp != NULL) {
		if (cnp->cn_namelen >= (size_t)(out - buf))
			return (NULL);
		out -= cnp->cn_namelen;
		memcpy(out, cnp->cn_nameptr, cnp->cn_namelen);
		*--out = '/';
	}

	vfs_smr_enter();
	seq = vn_seqc_read_any(vp);
	while (vp != rootvnode) {
		if (seqc_in_modify(seq))
			goto fail;
		entry = NULL;
		if ((vp->v_vflag & VV_ROOT) != 0) {
			mp = atomic_load_ptr(&vp->v_mount);
			if (mp == NULL)
				goto fail;
			parent = atomic_load_ptr(&mp->mnt_vnodecovered);
			if (parent == NULL)
				goto fail;
		} else {
			entry = atomic_load_consume_ptr(&vp->v_cache_dd);
			if (entry == NULL ||
			    (atomic_load_char(&entry->nc_flag) &
			    (NCF_ISDOTDOT | NCF_NEGATIVE | NCF_INVALID |
			    NCF_WIP)) != 0)
				goto fail;
			if (entry->n_un.nu_vp != vp ||
			    entry->nc_nlen >= out - buf)
				goto fail;
			out -= entry->nc_nlen;
			memcpy(out, entry->nc_name, entry->nc_nlen);
			*--out = '/';
			parent = entry->nc_dvp;
		}
		next = vn_seqc_read_any(parent);
		if (seqc_in_modify(next) || !vn_seqc_consistent(vp, seq))
			goto fail;
		if (entry != NULL &&
		    (entry != atomic_load_ptr(&vp->v_cache_dd) ||
		    (atomic_load_char(&entry->nc_flag) &
		    (NCF_INVALID | NCF_WIP)) != 0))
			goto fail;
		vp = parent;
		seq = next;
	}
	vfs_smr_exit();
	return (*out == '\0' ? "/" : out);
fail:
	vfs_smr_exit();
	return (NULL);
}

static bool
covers(const char *root, size_t n, const char *path)
{

	return (strncmp(root, path, n) == 0 &&
	    (n == 1 || path[n] == '/' || path[n] == '\0'));
}

/* The longest matching root wins.  A mask limits writes but grants nothing. */
static int
authorize(const struct policy *policy, const char *path, enum operation op)
{
	const char *end, *root, *rule;
	size_t length, matched, n;
	char access;
	bool ancestor, writing;

	if (path == NULL)
		return (EACCES);
	length = strlen(path);
	writing = op == WRITE_PATH || op == CHANGE_NAME;
	for (; policy != NULL; policy = policy->parent) {
		end = policy->data + policy->size;
		access = 'd';
		matched = 0;
		ancestor = false;
		for (rule = policy->data + 1; rule < end; rule = root + n + 1) {
			root = rule + 1;
			n = strlen(root);
			if (*rule == 'm') {
				if (writing && covers(root, n, path))
					return (EACCES);
				if (op == CHANGE_NAME &&
				    covers(path, length, root))
					return (EACCES);
				continue;
			}
			if (n >= matched && covers(root, n, path)) {
				matched = n;
				access = *rule;
			} else if (length < n && covers(path, length, root))
				ancestor = true;
		}
		if (op == TRAVERSE && ancestor)
			continue;
		if (access == 'd' || (writing && access != 'w') ||
		    (op == CHANGE_NAME && ancestor))
			return (EACCES);
	}
	return (0);
}

static int
check(struct ucred *cred, struct vnode *vp, struct componentname *cnp,
    enum operation op)
{
	struct policy *policy;
	struct vattr attr;
	const char *path;
	char *buf;
	int error, n;

	policy = sandbox(cred);
	if (policy == NULL)
		return (0);
	/* A reverse cache entry cannot distinguish hard links. */
	if (cnp == NULL && op == WRITE_PATH && vp->v_type != VDIR &&
	    vp->v_type != VCHR) {
		if (VOP_GETATTR(vp, &attr, cred) != 0 || attr.va_nlink != 1)
			return (EACCES);
	}
	buf = malloc(MAXPATHLEN, M_SANDBOX, M_NOWAIT);
	if (buf == NULL)
		return (ENOMEM);
	if (cnp == NULL && vp->v_type == VCHR && vp->v_rdev != NULL) {
		/* devfs does not cache character devices. */
		n = snprintf(buf, MAXPATHLEN, "/dev/%s", devtoname(vp->v_rdev));
		path = n >= 0 && n < MAXPATHLEN ? buf : NULL;
	} else
		path = cached_path(vp, cnp, buf);
	error = authorize(policy, path, op);
	free(buf, M_SANDBOX);
	return (error);
}

static int
lookup(struct ucred *cred, struct vnode *dvp, struct label *label,
    struct componentname *cnp)
{

	if (sandbox(cred) == NULL || (cnp->cn_flags & ISDOTDOT) != 0 ||
	    (cnp->cn_namelen == 1 && cnp->cn_nameptr[0] == '.'))
		return (0);
	/* Preserve the name for open(O_CREAT) on an existing file. */
	if (cnp->cn_nameiop == CREATE)
		cnp->cn_flags |= MAKEENTRY;
	return (check(cred, dvp, cnp,
	    (cnp->cn_flags & ISLASTCN) != 0 ? READ_PATH : TRAVERSE));
}

static int
open_path(struct ucred *cred, struct vnode *vp, struct label *label,
    accmode_t mode)
{

	/* The create hook already authorized a new file. */
	if ((mode & VCREAT) != 0)
		return (0);
	return (check(cred, vp, NULL,
	    (mode & VMODIFY_PERMS) != 0 ? WRITE_PATH : READ_PATH));
}

static int
create(struct ucred *cred, struct vnode *dvp, struct label *label,
    struct componentname *cnp, struct vattr *attr)
{

	return (check(cred, dvp, cnp, CHANGE_NAME));
}

static int
change_name(struct ucred *cred, struct vnode *dvp, struct label *dl,
    struct vnode *vp, struct label *vl, struct componentname *cnp)
{

	return (check(cred, dvp, cnp, CHANGE_NAME));
}

static int
link_path(struct ucred *cred, struct vnode *dvp, struct label *dl,
    struct vnode *vp, struct label *vl, struct componentname *cnp)
{
	int error;

	error = check(cred, vp, NULL, WRITE_PATH);
	if (error != 0)
		return (error);
	return (check(cred, dvp, cnp, CHANGE_NAME));
}

static int
rename_to(struct ucred *cred, struct vnode *dvp, struct label *dl,
    struct vnode *vp, struct label *vl, int same, struct componentname *cnp)
{

	return (check(cred, dvp, cnp, CHANGE_NAME));
}

static int
read_path(struct ucred *cred, struct vnode *vp, struct label *label)
{

	return (check(cred, vp, NULL, READ_PATH));
}

static int
exec_path(struct ucred *cred, struct vnode *vp, struct label *label,
    struct image_params *imgp, struct label *execlabel)
{

	return (read_path(cred, vp, label));
}

/* A descriptor opened under the same policy may outlive its name. */
static int
read_file(struct ucred *cred, struct ucred *file_cred, struct vnode *vp,
    struct label *label)
{

	if (sandbox(cred) == NULL || sandbox(cred) == sandbox(file_cred))
		return (0);
	return (check(cred, vp, NULL, READ_PATH));
}

static int
write_file(struct ucred *cred, struct ucred *file_cred, struct vnode *vp,
    struct label *label)
{

	if (sandbox(cred) == NULL || sandbox(cred) == sandbox(file_cred))
		return (0);
	return (check(cred, vp, NULL, WRITE_PATH));
}

static int
map_file(struct ucred *cred, struct vnode *vp, struct label *label, int prot,
    int flags)
{
	bool modify;

	modify = (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0;
	return (check(cred, vp, NULL, modify ? WRITE_PATH : READ_PATH));
}

/* Only the trailing arguments differ between metadata hooks. */
#define	METADATA(name, op, ...)						\
static int								\
name(struct ucred *cred, struct vnode *vp, struct label *label,		\
    __VA_ARGS__)							\
{									\
									\
	return (check(cred, vp, NULL, op));				\
}

METADATA(get_acl, READ_PATH, acl_type_t type)
METADATA(get_attribute, READ_PATH, int ns, const char *name)
METADATA(list_attributes, READ_PATH, int ns)
METADATA(set_mode, WRITE_PATH, mode_t mode)
METADATA(set_owner, WRITE_PATH, uid_t uid, gid_t gid)
METADATA(set_flags, WRITE_PATH, u_long flags)
METADATA(set_times, WRITE_PATH, struct timespec atime, struct timespec mtime)
METADATA(set_acl, WRITE_PATH, acl_type_t type, struct acl *acl)
METADATA(delete_acl, WRITE_PATH, acl_type_t type)
METADATA(set_attribute, WRITE_PATH, int ns, const char *name)
METADATA(relabel, WRITE_PATH, struct label *newlabel)

static int
revoke_path(struct ucred *cred, struct vnode *vp, struct label *label)
{

	return (check(cred, vp, NULL, WRITE_PATH));
}

static int
check_socket(struct ucred *cred, int domain, int type, int protocol)
{
	struct policy *policy;

	policy = sandbox(cred);
	if (policy == NULL || !policy->isolated)
		return (0);
	/* Casper uses private pairs.  Check bind and connect separately. */
	if (domain == AF_LOCAL &&
	    curthread->td_sa.callp == &sysent[SYS_socketpair])
		return (0);
	return (EPERM);
}

static int
check_address(struct ucred *cred, struct socket *so, struct label *label,
    struct sockaddr *address)
{

	return (check_socket(cred, 0, 0, 0));
}

static int
socket_io(struct ucred *cred, struct socket *so, struct label *label)
{
	struct policy *origin, *policy;

	policy = sandbox(cred);
	if (policy == NULL || !policy->isolated)
		return (0);
	/* Only private pairs can originate under an isolated credential. */
	origin = sandbox(so->so_cred);
	return (origin != NULL && origin->isolated ? 0 : EPERM);
}

static int
listen_socket(struct ucred *cred, struct socket *so, struct label *label)
{

	return (check_socket(cred, 0, 0, 0));
}

static int
privilege(struct ucred *cred, int priv)
{

	if (sandbox(cred) == NULL)
		return (0);
	switch (priv) {
	case PRIV_KLD_LOAD:
	case PRIV_KLD_UNLOAD:
	case PRIV_KMEM_READ:
	case PRIV_KMEM_WRITE:
	case PRIV_JAIL_ATTACH:
	case PRIV_JAIL_SET:
	case PRIV_VFS_MOUNT:
	case PRIV_VFS_UNMOUNT:
	case PRIV_VFS_CHROOT:
	case PRIV_VFS_FCHROOT:
	case PRIV_VFS_FHOPEN:
	case PRIV_VFS_MKNOD_DEV:
		return (EPERM);
	default:
		return (0);
	}
}

static int
debug(struct ucred *cred, struct proc *p)
{
	struct policy *policy;

	policy = sandbox(cred);
	return (policy == NULL || policy == sandbox(p->p_ucred) ? 0 : EPERM);
}

static struct mac_policy_ops operations = {
	.mpo_syscall = install,
	.mpo_cred_init_label = init_label,
	.mpo_cred_copy_label = copy_label,
	.mpo_cred_destroy_label = destroy_label,
	.mpo_vnode_check_lookup = lookup,
	.mpo_vnode_check_open = open_path,
	.mpo_vnode_check_access = open_path,
	.mpo_vnode_check_chdir = read_path,
	.mpo_vnode_check_exec = exec_path,
	.mpo_vnode_check_readlink = read_path,
	.mpo_vnode_check_readdir = read_path,
	.mpo_vnode_check_create = create,
	.mpo_vnode_check_read = read_file,
	.mpo_vnode_check_stat = read_file,
	.mpo_vnode_check_mmap = map_file,
	.mpo_vnode_check_write = write_file,
	.mpo_vnode_check_unlink = change_name,
	.mpo_vnode_check_link = link_path,
	.mpo_vnode_check_rename_from = change_name,
	.mpo_vnode_check_rename_to = rename_to,
	.mpo_vnode_check_setmode = set_mode,
	.mpo_vnode_check_setowner = set_owner,
	.mpo_vnode_check_setflags = set_flags,
	.mpo_vnode_check_setutimes = set_times,
	.mpo_vnode_check_getacl = get_acl,
	.mpo_vnode_check_getextattr = get_attribute,
	.mpo_vnode_check_listextattr = list_attributes,
	.mpo_vnode_check_setacl = set_acl,
	.mpo_vnode_check_deleteacl = delete_acl,
	.mpo_vnode_check_setextattr = set_attribute,
	.mpo_vnode_check_deleteextattr = set_attribute,
	.mpo_vnode_check_relabel = relabel,
	.mpo_vnode_check_revoke = revoke_path,
	.mpo_socket_check_create = check_socket,
	.mpo_socket_check_bind = check_address,
	.mpo_socket_check_connect = check_address,
	.mpo_socket_check_listen = listen_socket,
	.mpo_socket_check_accept = listen_socket,
	.mpo_socket_check_send = socket_io,
	.mpo_socket_check_receive = socket_io,
	.mpo_proc_check_debug = debug,
	.mpo_priv_check = privilege,
};

/* Labels must survive every exec. Do not permit unload while policies exist. */
MAC_POLICY_SET(&operations, mac_exec_sandbox, "cl-exec-sandbox", 0, &slot);
