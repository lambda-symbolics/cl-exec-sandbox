#if !defined(__OpenBSD__) && !defined(__APPLE__) && !defined(__FreeBSD__) && !defined(__NetBSD__)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/mac.h>
#elif defined(__NetBSD__)
#include <sys/sysctl.h>
#include <fcntl.h>
#endif
#if defined(__FreeBSD__) || defined(__NetBSD__)
#include <limits.h>
#include <stdlib.h>
#endif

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

#if defined(__FreeBSD__) || defined(__NetBSD__)
static int confine(int argc, char **argv)
{
  size_t size = 1;
  int end = 3;
  char network, *rules, *cursor;

  if (argc < 6)
    fail_message("missing BSD policy or program");
  if (!strcmp(argv[2], "isolated"))
    network = '-';
  else if (!strcmp(argv[2], "enabled"))
    network = '+';
  else
    fail_message("unsupported BSD network policy");
  for (; end < argc && strcmp(argv[end], "--"); end++)
    size += strlen(argv[end]) + 1;
  if (end == 3 || end + 1 >= argc || size > INT_MAX)
    fail_message("invalid BSD policy");
  rules = malloc(size);
  if (!rules)
    fail("allocating BSD policy");
  rules[0] = network;
  cursor = rules + 1;
  for (int i = 3; i < end; i++)
    cursor = stpcpy(cursor, argv[i]) + 1;
#ifdef __NetBSD__
  if (fcntl(3, F_CLOSEM) == -1 && errno != EBADF)
    fail("closing inherited descriptors");
  if (sysctlbyname("security.exec_sandbox", NULL, NULL, rules, size) == -1)
    fail("installing exec_sandbox policy");
#else
  closefrom(3);
  if (mac_syscall("mac_exec_sandbox", (int)size, rules) == -1)
    fail("installing mac_exec_sandbox policy");
#endif
  free(rules);
  return end;
}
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
#elif defined(__FreeBSD__)
  if (argc > 1 && !strcmp(argv[1], "--freebsd"))
    i = confine(argc, argv);
#elif defined(__NetBSD__)
  if (argc > 1 && !strcmp(argv[1], "--netbsd"))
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
