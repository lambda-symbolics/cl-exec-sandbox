/* A private socket pair connects the server to this launcher. Each request
 * carries its own stdio, payload pipe and lifetime socket. Only the launcher
 * owns the mandatory policy. No request can replace it or select a direct exec. */
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

extern char **environ;

enum { PAYLOAD = 3, LIFETIME, CHANNELS };

static int transfer_channels(int socket_fd, int channels[CHANNELS], int sending)
{
  union {
    struct cmsghdr align;
    unsigned char bytes[CMSG_SPACE(CHANNELS * sizeof(int))];
  } control = {0};
  char tag = 'W';
  struct iovec part = { &tag, 1 };
  struct msghdr message = {0};
  message.msg_iov = &part;
  message.msg_iovlen = 1;
  message.msg_control = control.bytes;
  message.msg_controllen = sizeof(control.bytes);
  struct cmsghdr *header;
  size_t size = CHANNELS * sizeof(int);
  if (sending) {
    header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(size);
    memcpy(CMSG_DATA(header), channels, size);
    if (sendmsg(socket_fd, &message, 0) != 1)
      fail("send workspace request");
  } else {
    ssize_t n = recvmsg(socket_fd, &message, 0);
    if (n == 0)
      return 0;
    if (n < 0)
      fail("receive workspace request");
    header = CMSG_FIRSTHDR(&message);
    if (tag != 'W' || (message.msg_flags & MSG_CTRUNC) || !header ||
        header->cmsg_type != SCM_RIGHTS || header->cmsg_level != SOL_SOCKET ||
        header->cmsg_len != CMSG_LEN(size))
      fail_message("invalid workspace request");
    memcpy(channels, CMSG_DATA(header), size);
  }
  return 1;
}

static void send_field(FILE *stream, const char *field)
{
  if (fputs(field, stream) == EOF || fputc(0, stream) == EOF)
    fail("send command");
}

static int workspace_client(int fd, char **args)
{
  int data[2], life[2];
  if (pipe(data) || socketpair(AF_UNIX, SOCK_STREAM, 0, life))
    fail("create workspace channels");
  int channels[] = {0, 1, 2, data[0], life[0]};
  transfer_channels(fd, channels, 1);
  close(fd);
  close(data[0]);
  close(life[0]);
  FILE *out = fdopen(data[1], "w");
  if (!out)
    fail("open request pipe");
  while (*args && strcmp(*args, "--"))
    send_field(out, *args++);
  if (!*args || !args[1] || !args[2])
    fail_message("missing workspace command");
  send_field(out, *args++);
  send_field(out, *args++); /* Working directory. */
  for (char **entry = environ; *entry; entry++)
    if (!strncmp(*entry, "WORKSPACE_", 10))
      send_field(out, *entry + 10);
  send_field(out, "");
  while (*args)
    send_field(out, *args++);
  if (fclose(out))
    fail("finish workspace request");
  unsigned char result;
  if (read(life[1], &result, 1) != 1)
    fail_message("workspace launcher disconnected");
  return result;
}

static char *field(FILE *stream, int optional)
{
  char *text = NULL;
  size_t capacity = 0;
  ssize_t size = getdelim(&text, &capacity, 0, stream);
  if (size < 0 && optional && feof(stream)) {
    free(text);
    return NULL;
  }
  if (size < 1 || text[size - 1])
    fail_message("incomplete workspace request");
  return text;
}

struct strings {
  char **items;
  size_t count;
};

static void append(struct strings *strings, char *value)
{
  char **items = realloc(strings->items, (strings->count + 2) * sizeof(char *));
  if (!items)
    fail("allocate arguments");
  strings->items = items;
  items[strings->count++] = value;
  items[strings->count] = NULL;
}

/* Read the command and its environment only after enforcing both policies. */
static void workspace_exec(FILE *stream)
{
  char *directory = field(stream, 0);
  if (directory[0] != '/' || chdir(directory))
    fail("enter workspace directory");
  struct strings env = {0}, command = {0};
  char *item;
  while (*(item = field(stream, 0)))
    append(&env, item);
  append(&env, NULL);
  while ((item = field(stream, 1)))
    append(&command, item);
  fclose(stream);
  if (!command.count || command.items[0][0] != '/')
    fail_message("expected an absolute program");
  execve(command.items[0], command.items, env.items);
  fail("execute workspace command");
}

static int beneath(const char *path, const char *root)
{
  size_t n = strlen(root);
  return !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}
#ifdef __linux__
#include "workspace-linux.h"
#else
#include "workspace-bsd.h"
#endif

static int wake_writer;

static void wake_supervisor(int signal_number)
{
  (void)signal_number;
  int saved = errno;
  ssize_t written = write(wake_writer, "!", 1);
  (void)written;
  errno = saved;
}

/* The request process owns the command group until exit or client loss. */
static void supervise(int channels[CHANNELS], char **policy)
{
  close(STDIN_FILENO);
  for (int i = 0; i < 3; i++) {
    if (dup2(channels[i], i) < 0)
      fail("install command stream");
    close(channels[i]);
  }
  int wake[2];
  if (pipe(wake))
    fail("create child notification");
  wake_writer = wake[1];
  struct sigaction action = {0};
  action.sa_handler = wake_supervisor;
  action.sa_flags = SA_NOCLDSTOP;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGCHLD, &action, NULL))
    fail("install child notification");
  pid_t child = fork();
  if (child < 0)
    fail("fork workspace command");
  if (!child) {
    signal(SIGCHLD, SIG_DFL);
    close(wake[0]);
    close(wake[1]);
    close(channels[LIFETIME]);
    if (setpgid(0, 0))
      fail("create command group");
    FILE *stream = fdopen(channels[PAYLOAD], "r");
    if (!stream || setvbuf(stream, NULL, _IONBF, 0))
      fail("open request");
    workspace_launch(stream, policy);
    _exit(125);
  }
  close(channels[PAYLOAD]);
  struct pollfd waits[] = {{channels[LIFETIME], POLLIN, 0}, {wake[0], POLLIN, 0}};
  int ready;
  do {
    ready = poll(waits, 2, -1);
  } while (ready < 0 && errno == EINTR);
  /* The unreaped leader reserves the process group ID. */
  kill(-child, SIGKILL);
  kill(child, SIGKILL);
  int status;
  while (waitpid(child, &status, 0) < 0)
    if (errno != EINTR)
      fail("wait for command");
  unsigned char result = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  if (write(channels[LIFETIME], &result, 1) != 1)
    _exit(125);
  _exit(0);
}

static int workspace_server(char **policy)
{
  workspace_prepare(policy);
  signal(SIGCHLD, SIG_IGN);
  if (write(STDOUT_FILENO, "W", 1) != 1)
    fail("notify workspace owner");
  int channels[CHANNELS];
  while (transfer_channels(STDIN_FILENO, channels, 0)) {
    pid_t pid = fork();
    if (!pid)
      supervise(channels, policy);
    for (int i = 0; i < CHANNELS; i++)
      close(channels[i]);
    if (pid < 0)
      fail("fork workspace supervisor");
  }
  return 0;
}
