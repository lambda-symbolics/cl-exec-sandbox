/* The process receives canonical, mandatory denials at startup. Each child
 * installs a single native policy before accepting a command. */
static void workspace_prepare(char **policy)
{
  for (char **path = policy; *path; path++)
    if (**path != '/' || !(*path)[1])
      fail_message("invalid protected directory");
}

#ifdef __APPLE__
#include <dlfcn.h>
#include <stdint.h>

static void profile_path(FILE *profile, const char *operation, const char *path)
{
  fprintf(profile, "(%s (subpath \"", operation);
  for (; *path; path++) {
    if ((unsigned char)*path < 32)
      fail_message("control character in sandbox path");
    if (*path == '\\' || *path == '"')
      fputc('\\', profile);
    fputc(*path, profile);
  }
  fputs("\"))\n", profile);
}
#endif

/* Resolve existing links and resolve the parent of absent metadata. */
static char *workspace_path(char *path, int writable)
{
  if (*path != '/')
    fail_message("expected an absolute workspace path");
  char *resolved = realpath(path, NULL);
  if (!resolved) {
    if (writable || errno != ENOENT)
      fail("resolve workspace path");
    char *name = strrchr(path, '/');
    if (name == path || !name[1])
      fail_message("missing workspace directory");
    *name++ = 0;
    char *parent = realpath(path, NULL);
    if (!parent || asprintf(&resolved, "%s/%s", parent, name) < 0)
      fail("resolve metadata parent");
    free(parent);
  }
  if (!strcmp(resolved, "/"))
    fail_message("refusing a workspace grant on the filesystem root");
  return resolved;
}

static void workspace_launch(FILE *stream, char **policy)
{
#ifdef __APPLE__
  char *text;
  size_t size;
  FILE *profile = open_memstream(&text, &size);
  if (!profile)
    fail("open Seatbelt profile");
  fputs("(version 1) (deny default) (allow process*) (allow signal) "
        "(allow mach-lookup) (allow sysctl-read) (allow file-read*) "
        "(allow file-write* (subpath \"/dev\")) (deny network*)\n", profile);
#else
  if (unveil("/", "rx"))
    fail("set read-only filesystem");
  for (char **deny = policy; *deny; deny++)
    if (unveil(*deny, ""))
      fail("protect directory");
  if (unveil("/dev/null", "rwc"))
    fail("allow null device");
#endif
  for (;;) {
    char *access = field(stream, 0);
    if (!strcmp(access, "--"))
      break;
    int writable = !strcmp(access, "write");
    char *path = workspace_path(field(stream, 0), writable);
    for (char **deny = policy; *deny; deny++)
      if (beneath(path, *deny))
        fail_message("workspace rule inside protected directory");
#ifdef __APPLE__
    profile_path(profile, writable ? "allow file-write*" : "deny file-write*", path);
#else
    if (unveil(path, writable ? "rwxc" : "rx"))
      fail("set workspace permissions");
#endif
  }
#ifdef __APPLE__
  for (; *policy; policy++)
    profile_path(profile, "deny file-read* file-write* process-exec", *policy);
  void *library = dlopen("/usr/lib/libsandbox.dylib", RTLD_NOW | RTLD_LOCAL);
  int (*sandbox_init)(const char *, uint64_t, char **);
  if (!library)
    fail_message("Seatbelt library unavailable");
  void *symbol = dlsym(library, "sandbox_init");
  memcpy(&sandbox_init, &symbol, sizeof(sandbox_init));
  if (!sandbox_init || ferror(profile) || fclose(profile) || sandbox_init(text, 0, NULL))
    fail("apply Seatbelt profile");
#else
  const char *promises = "stdio rpath wpath cpath fattr flock getpw proc exec prot_exec tty error";
  if (unveil(NULL, NULL) || pledge(promises, promises))
    fail("lock workspace policy");
#endif
  workspace_exec(stream);
}
