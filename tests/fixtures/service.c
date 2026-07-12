#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern char **environ;

static void *thread_main(void *unused) {
    (void)unused;
    return NULL;
}

static int read_path(const char *path) {
    char buffer[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("DENIED:%d\n", errno);
        return errno;
    }
    ssize_t count = read(fd, buffer, sizeof(buffer));
    close(fd);
    if (count <= 0) {
        return 20;
    }
    puts("READ_OK");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1 || strcmp(argv[1], "normal") == 0) {
        puts("OK");
        return 0;
    }
    if (strcmp(argv[1], "read") == 0 && argc == 3) {
        return read_path(argv[2]);
    }
    if (strcmp(argv[1], "exec") == 0) {
        char *const shell_argv[] = {"sh", "-c", "exit 0", NULL};
        execve("/bin/sh", shell_argv, environ);
        return errno;
    }
    if (strcmp(argv[1], "connect") == 0) {
        struct sockaddr_in address = {
            .sin_family = AF_INET,
            .sin_port = htons(9),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            return errno;
        }
        int result = connect(fd, (struct sockaddr *)&address, sizeof(address));
        close(fd);
        return result == 0 ? 0 : errno;
    }
    if (strcmp(argv[1], "thread") == 0) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, thread_main, NULL) != 0) {
            return 30;
        }
        pthread_join(thread, NULL);
        puts("THREAD_OK");
        return 0;
    }
    return 64;
}
