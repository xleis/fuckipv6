#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKETS (1u << 25)
#define BATCH_SIZE 32
#define MAX_DATAGRAM 65507

static volatile sig_atomic_t stopping;
static void finish(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

static void check(int success, const char *operation) {
    if (!success) {
        perror(operation);
        exit(1);
    }
}

static double seconds(void) {
    struct timespec now;
    check(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "clock_gettime");
    return now.tv_sec + now.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: %s send|recv IPv6 port payload seconds receive_buffer\n", argv[0]);
        return 2;
    }
    struct sockaddr_in6 address = {.sin6_family = AF_INET6, .sin6_port = htons(atoi(argv[3]))};
    if (inet_pton(AF_INET6, argv[2], &address.sin6_addr) != 1)
        return 2;
    int length = atoi(argv[4]);
    int duration = atoi(argv[5]);
    int socket_size = atoi(argv[6]);
    int port = atoi(argv[3]);
    if (length < (int)sizeof(uint32_t) || length > MAX_DATAGRAM || duration < 1 || duration > 600 ||
        port < 1 || port > 65535 || socket_size < 0) {
        return 2;
    }
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    check(fd >= 0, "socket");
    struct sigaction signals = {.sa_handler = finish};
    check(sigaction(SIGINT, &signals, NULL) == 0, "sigaction");
    if (!strcmp(argv[1], "send")) {
        check(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0, "connect");
        unsigned char data[MAX_DATAGRAM] = {0};
        unsigned errors = 0, sent = 0;
        double started = seconds();
        while (sent < MAX_PACKETS && !stopping &&
               (((sent + errors) % 64) || seconds() - started < duration)) {
            uint32_t id = htonl(sent);
            memcpy(data, &id, sizeof(id));
            ssize_t n = send(fd, data, length, 0);
            if (n == length)
                ++sent;
            else if (n < 0 && (errno == ENOBUFS || errno == EINTR))
                ++errors;
            else
                check(0, "send");
        }
        double elapsed = seconds() - started;
        printf("{\"sent\":%u,\"send_errors\":%u,\"seconds\":%.6f}\n", sent, errors, elapsed);
        check(sent < MAX_PACKETS || elapsed >= duration, "sequence capacity exceeded");
    } else if (!strcmp(argv[1], "recv")) {
        check(!socket_size ||
                  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &socket_size, sizeof(socket_size)) == 0,
              "SO_RCVBUF");
        check(bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0, "bind");
        socklen_t option_len = sizeof(socket_size);
        check(getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &socket_size, &option_len) == 0, "getsockopt");
        unsigned char *seen = calloc(MAX_PACKETS / 8, 1);
        check(seen != NULL, "calloc");
        char *data = calloc(BATCH_SIZE, length);
        check(data != NULL, "receive buffers");
        struct iovec buffers[BATCH_SIZE];
        struct mmsghdr messages[BATCH_SIZE] = {0};
        for (unsigned i = 0; i < BATCH_SIZE; ++i) {
            buffers[i] = (struct iovec){.iov_base = data + i * length, .iov_len = length};
            messages[i].msg_hdr.msg_iov = &buffers[i];
            messages[i].msg_hdr.msg_iovlen = 1;
        }
        unsigned received = 0, duplicate = 0, invalid = 0, max_id = 0;
        struct pollfd poll_fd = {.fd = fd, .events = POLLIN};
        puts("ready");
        fflush(stdout);
        while (1) {
            int count = recvmmsg(fd, messages, BATCH_SIZE, MSG_DONTWAIT, NULL);
            if (count < 0) {
                if (errno == EINTR)
                    continue;
                check(errno == EAGAIN, "recvmmsg");
                if (stopping)
                    break;
                int ready = poll(&poll_fd, 1, 100);
                check(ready >= 0 || errno == EINTR, "poll");
                continue;
            }
            for (int i = 0; i < count; ++i) {
                uint32_t id;
                memcpy(&id, data + i * length, sizeof(id));
                id = ntohl(id);
                if (messages[i].msg_len != (unsigned)length ||
                    (messages[i].msg_hdr.msg_flags & MSG_TRUNC) || id >= MAX_PACKETS) {
                    ++invalid;
                    continue;
                }
                if (seen[id / 8] & (1u << (id % 8)))
                    ++duplicate;
                else {
                    seen[id / 8] |= 1u << (id % 8);
                    ++received;
                    if (id > max_id)
                        max_id = id;
                }
            }
        }
        printf("{\"received\":%u,\"max_id\":%u,\"duplicate\":%u,\"invalid\":%u,\"rcvbuf\":%d}\n",
               received, max_id, duplicate, invalid, socket_size);
        free(data);
        free(seen);
    } else
        return 2;
    close(fd);
    return 0;
}
