#if !defined(__OpenBSD__) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static void fail(const char *message)
{
  fprintf(stderr, "cl-exec-sandbox-process-group: %s: %s\n", message,
          strerror(errno));
  _exit(125);
}

static void fail_message(const char *message)
{
  fprintf(stderr, "cl-exec-sandbox-process-group: %s\n", message);
  _exit(125);
}

#ifdef __OpenBSD__
static int confine(int argc, char **argv)
{
  const char *promises;
  int i = 3;

#define BASE "stdio rpath wpath cpath fattr flock getpw proc exec prot_exec tty error"
  if (argc < 7)
    fail_message("missing OpenBSD policy or program");
  if (!strcmp(argv[2], "isolated"))
    promises = BASE;
  else if (!strcmp(argv[2], "enabled"))
    promises = BASE " inet dns unix sendfd recvfd";
  else
    fail_message("unsupported OpenBSD network policy");
#undef BASE

  closefrom(3);
  for (; i + 1 < argc && strcmp(argv[i], "--"); i += 2) {
    if (argv[i + 1][0] != '/')
      fail_message("unveil requires absolute paths");
    if (unveil(argv[i + 1], argv[i]) == -1)
      fail("unveil");
  }
  if (i == 3 || i + 1 >= argc || strcmp(argv[i], "--"))
    fail_message("invalid OpenBSD policy");
  if (unveil(NULL, NULL) == -1)
    fail("locking unveil");
  /* OpenBSD preserves unveil across exec only with explicit execpromises. */
  if (pledge(promises, promises) == -1)
    fail("pledge");
  return i;
}
#endif

#if defined(__OpenBSD__) || defined(__APPLE__)
#include "workspace.h"
#endif
int main(int argc, char **argv)
{
#if defined(__OpenBSD__) || defined(__APPLE__)
  if (argc >= 3 && !strcmp(argv[1], "workspace-server"))
    return workspace_server(argv + 2);
  if (argc >= 6 && !strcmp(argv[1], "workspace-client"))
    return workspace_client(atoi(argv[2]), argv + 3);
#endif
  int i = 1;
#ifdef __OpenBSD__
  if (argc > 1 && !strcmp(argv[1], "--openbsd"))
    i = confine(argc, argv);
#endif
  if (argc < i + 2 || strcmp(argv[i], "--") != 0)
    fail_message("usage: cl-exec-sandbox-process-group -- PROGRAM [ARG ...]");
  if (setpgid(0, 0) != 0)
    fail("could not create process group");
  execv(argv[i + 1], &argv[i + 1]);
  fail("could not execute command");
  return 125;
}
