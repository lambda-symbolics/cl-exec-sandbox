/* Pin both trusted executables before the caller enters Landlock. Bubblewrap
 * must finish its mounts before the inner helper applies Landlock. */
#include <linux/landlock.h>
#include <linux/openat2.h>
static int wrapper, inner;

static void workspace_prepare(char **policy)
{
  if (!policy[0] || !policy[1] || !policy[2] || policy[2][0] == '/')
    fail_message("missing Landlock rules or Bubblewrap");
  wrapper = open(policy[1], O_RDONLY | O_CLOEXEC);
  inner = open("/proc/self/exe", O_RDONLY);
  if (wrapper < 0 || inner < 0)
    fail("pin workspace executables");
  if (prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    fail("protect workspace launcher");
}

/* Each command needs its own ruleset because the private mounts have new
 * inodes. Replay the pinned grants and close the pins before Bubblewrap. */
static int workspace_ruleset(char **policy)
{
  uint64_t handled = strtoull(policy[0], NULL, 10);
  int fd = syscall(SYS_landlock_create_ruleset, &handled, sizeof(handled), 0);
  /* Landlock creates the descriptor with FD_CLOEXEC. The inner helper
   * needs it across both execs and closes it before running the command. */
  if (fd < 0 || fcntl(fd, F_SETFD, 0) < 0)
    fail("create workspace Landlock ruleset");
  for (char **item = policy + 2; *item && **item != '/'; item++) {
    char *end;
    int source = strtol(*item, &end, 10);
    if (*end != ':' || source < 3)
      fail_message("invalid Landlock grant");
    struct landlock_path_beneath_attr rule = {
      .allowed_access = strtoull(end + 1, NULL, 10), .parent_fd = source
    };
    if (syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0))
      fail("apply pinned Landlock grant");
    close(source);
  }
  return fd;
}

static int workspace_private_proc(const char *mode)
{
  if (!strcmp(mode, "private"))
    return 1;
  if (strcmp(mode, "inherit"))
    fail_message("invalid workspace procfs mode");
  return 0;
}

/* Grant access only to new mounts. Inherited mounts use the pinned grants. */
static void workspace_mount(int ruleset, const char *path, uint64_t rights)
{
  struct landlock_path_beneath_attr rule = {
    .allowed_access = rights,
    .parent_fd = open(path, O_PATH | O_DIRECTORY | O_NOFOLLOW)
  };
  if (rule.parent_fd < 0 || syscall(SYS_landlock_add_rule, ruleset,
                                    LANDLOCK_RULE_PATH_BENEATH, &rule, 0))
    fail("allow private workspace mount");
  close(rule.parent_fd);
}

static int workspace_inner(char **args)
{
  workspace_mount(atoi(args[0]), "/dev", 0xffff);
  if (workspace_private_proc(args[3]))
    workspace_mount(atoi(args[0]), "/proc", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR);
  if (syscall(SYS_landlock_restrict_self, atoi(args[0]), 0))
    fail("apply mandatory Landlock policy");
  close(atoi(args[0]));
  close(atoi(args[1]));
  install_seccomp("isolated");
  FILE *stream = fdopen(atoi(args[2]), "r");
  if (!stream)
    fail("open command input");
  workspace_exec(stream);
  return 125;
}

static void workspace_launch(FILE *stream, char **policy)
{
  char *procfs = field(stream, 0);
  int ruleset = workspace_ruleset(policy);
  struct strings command = {0};
  char *base[] = {"bwrap", "--die-with-parent", "--new-session", "--unshare-user",
                  "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
                  "--ro-bind", "/", "/", "--dev", "/dev", NULL};
  for (char **arg = base; *arg; arg++)
    append(&command, *arg);
  if (workspace_private_proc(procfs)) {
    append(&command, "--proc");
    append(&command, "/proc");
  }
  for (;;) {
    char *access = field(stream, 0);
    if (!strcmp(access, "--"))
      break;
    char *path = field(stream, 0);
    if (*path != '/' || !path[1] || strstr(path, "//") || strstr(path, "/./") ||
        strstr(path, "/../") || !strcmp(strrchr(path, '/'), "/.") ||
        !strcmp(strrchr(path, '/'), "/..") || beneath(path, "/proc") ||
        beneath(path, "/dev") || (strcmp(access, "read") && strcmp(access, "write")))
      fail_message("invalid workspace mount");
    for (char **deny = policy + 2; *deny; deny++)
      if (**deny == '/' && beneath(path, *deny))
        fail_message("workspace mount inside protected directory");
    /* Keep the same source through Bubblewrap setup. Never follow a link
     * into a denied tree or a descriptor of the launcher. */
    struct open_how how = {.flags = O_PATH, .resolve = RESOLVE_NO_SYMLINKS};
    int source = syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    char *descriptor;
    if (source < 0 || asprintf(&descriptor, "%d", source) < 0)
      fail("pin workspace mount");
    append(&command, !strcmp(access, "write") ? "--bind-fd" : "--ro-bind-fd");
    append(&command, descriptor);
    append(&command, path);
  }
  char executable[sizeof("/proc/self/fd/") + sizeof(int) * CHAR_BIT];
  char helper[sizeof(int) * CHAR_BIT], payload[sizeof(int) * CHAR_BIT];
  char descriptor[sizeof(int) * CHAR_BIT];
  snprintf(descriptor, sizeof(descriptor), "%d", ruleset);
  snprintf(executable, sizeof(executable), "/proc/self/fd/%d", inner);
  snprintf(helper, sizeof(helper), "%d", inner);
  snprintf(payload, sizeof(payload), "%d", fileno(stream));
  append(&command, "--chdir");
  append(&command, "/");
  append(&command, "--");
  append(&command, executable);
  append(&command, "workspace-inner");
  append(&command, descriptor);
  append(&command, helper);
  append(&command, payload);
  append(&command, procfs);
  fexecve(wrapper, command.items, environ);
  fail("start Bubblewrap");
}
