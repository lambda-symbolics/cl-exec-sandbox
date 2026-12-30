/* Run as an ordinary user in an empty directory on FFS or UFS. */
#include <sys/param.h>
#include <sys/stat.h>
#ifdef __NetBSD__
#include <sys/sysctl.h>
#else
#include <sys/mac.h>
#endif

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pthread_barrier_t barrier;

static void
check_access(void)
{

	if (open("hidden/file", O_RDONLY) != -1 || errno != EACCES)
		errx(1, "cached lookup");
	if (open("alias/new", O_CREAT | O_WRONLY, 0600) != -1 || errno != EACCES)
		errx(1, "create via symlink");
	if (rename("hidden", "moved") != -1 || errno != EACCES)
		errx(1, "rename");
	if (access("visible", R_OK) == -1)
		err(1, "sibling");
}

static void *
worker(void *arg)
{

	pthread_barrier_wait(&barrier);
	pthread_barrier_wait(&barrier);
	check_access();
	return NULL;
}

static int
install(const char *path)
{
	char policy[PATH_MAX + 8];
	int n;

#ifdef __NetBSD__
	n = snprintf(policy, sizeof(policy), "\001%s", path);
	return sysctlbyname("security.exec_sandbox", NULL, NULL, policy, n + 1);
#else
	n = snprintf(policy, sizeof(policy), "+w/%cd%s", 0, path);
	return mac_syscall("mac_exec_sandbox", n + 1, policy);
#endif
}

int
main(int argc, char **argv)
{
	char path[PATH_MAX];
	pthread_t thread;
#ifdef __NetBSD__
	int fd;
#endif

	if (argc == 2) {
		check_access();
		return EXIT_SUCCESS;
	}
	if (mkdir("hidden", 0700) || symlink("hidden", "alias") ||
	    close(creat("hidden/file", 0600)) || close(creat("visible", 0600)) ||
	    access("hidden/file", R_OK) || realpath("hidden", path) == NULL)
		err(1, "fixture");
#ifdef __NetBSD__
	fd = open("hidden", O_RDONLY | O_DIRECTORY);
	if (fd == -1 || install(path) != -1 || errno != EBUSY || close(fd))
		errx(1, "open directory");
	if (chdir("hidden") || install(path) != -1 || errno != EACCES ||
	    chdir(".."))
		errx(1, "working directory");
#endif
	if (pthread_barrier_init(&barrier, NULL, 2) ||
	    pthread_create(&thread, NULL, worker, NULL))
		errx(1, "thread setup");
	pthread_barrier_wait(&barrier);
	if (install(path) == -1)
		err(1, "install");
#ifdef __NetBSD__
	if (install(path) != -1 || errno != EPERM)
		errx(1, "replacement");
#endif
	pthread_barrier_wait(&barrier);
	if (pthread_join(thread, NULL))
		errx(1, "thread join");
	check_access();
	if (system("./check child") != 0)
		errx(1, "fork and exec");
	puts("PASS: directory policy, existing thread, fork and exec");
	return EXIT_SUCCESS;
}
