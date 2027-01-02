/*
 * ipv6-v6only.c - Regression for IPV6_V6ONLY socket option semantics.
 *
 * Linux requires IPV6_V6ONLY to be stored per AF_INET6 socket, rejects changing
 * it after the socket has been bound, and prevents a V6ONLY socket from
 * connecting to an IPv4-mapped destination.  See issue #2345.
 */

#include "test_framework.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif

#ifndef TUNSETIFF
#define TUNSETIFF 0x400454cau
#endif
#ifndef IFF_TUN
#define IFF_TUN 0x0001
#endif
#ifndef IFF_NO_PI
#define IFF_NO_PI 0x1000
#endif

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    CHECK(flags >= 0, "read socket flags");
    if (flags >= 0)
        CHECK_RET(fcntl(fd, F_SETFL, flags | O_NONBLOCK), 0, "set O_NONBLOCK");
}

static void build_mapped_loopback(struct sockaddr_in6 *addr, unsigned short port)
{
    memset(addr, 0, sizeof(*addr));
    addr->sin6_family = AF_INET6;
    addr->sin6_port = htons(port);
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr->sin6_addr) == 1,
          "build IPv4-mapped loopback address");
}

static void tun_set_ifname(char *dst, const char *src)
{
    size_t len = strnlen(src, IFNAMSIZ - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static int tun_set_ipv4_addr(int ctl, const char *dev, const char *addr)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    tun_set_ifname(ifr.ifr_name, dev);
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, addr, &sin->sin_addr) != 1)
        return -1;
    return ioctl(ctl, SIOCSIFADDR, &ifr);
}

static int tun_set_up(int ctl, const char *dev)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    tun_set_ifname(ifr.ifr_name, dev);
    if (ioctl(ctl, SIOCGIFFLAGS, &ifr) != 0)
        return -1;
    ifr.ifr_flags |= IFF_UP;
    return ioctl(ctl, SIOCSIFFLAGS, &ifr);
}

static int tun_route(int ctl, const char *dev, unsigned long request, const char *dst,
                     const char *mask)
{
    struct rtentry rt;
    memset(&rt, 0, sizeof(rt));
    struct sockaddr_in *sin = (struct sockaddr_in *)&rt.rt_dst;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, dst, &sin->sin_addr) != 1)
        return -1;
    sin = (struct sockaddr_in *)&rt.rt_genmask;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, mask, &sin->sin_addr) != 1)
        return -1;
    rt.rt_flags = RTF_UP;
    rt.rt_dev = (char *)dev;
    return ioctl(ctl, request, &rt);
}

static uint32_t checksum_add(uint32_t sum, const unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len; i += 2)
    {
        uint16_t word = data[i];
        if (i + 1 < len)
            word = (uint16_t)((word << 8) | data[i + 1]);
        else
            word <<= 8;
        sum += word;
    }
    return sum;
}

static uint16_t checksum_finish(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static void noop_signal_handler(int signo)
{
    (void)signo;
}

struct bind_race_args {
    int fd;
    atomic_int *start;
    struct sockaddr_in6 addr;
    int rc;
    int err;
};

static void *bind_race_thread(void *arg)
{
    struct bind_race_args *args = arg;
    while (!atomic_load(args->start))
        ;
    args->rc = bind(args->fd, (struct sockaddr *)&args->addr, sizeof(args->addr));
    args->err = errno;
    return NULL;
}

static void *set_race_thread(void *arg)
{
    struct bind_race_args *args = arg;
    int enabled = 1;
    while (!atomic_load(args->start))
        ;
    args->rc = setsockopt(args->fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled));
    args->err = errno;
    return NULL;
}

static void test_v6only_bound_socket(int type, const char *name)
{
    int fd = socket(AF_INET6, type, 0);
    CHECK(fd >= 0, name);
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "set IPV6_V6ONLY before bind");
    int got = -1;
    socklen_t got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len),
              0, "get IPV6_V6ONLY before bind");
    CHECK(got == 1, "IPV6_V6ONLY stores the value assigned before bind");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = 0;
    CHECK(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1, "build ::1 bind address");
    CHECK_RET(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0,
              "bind an AF_INET6 socket");

    int disabled = 0;
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
              EINVAL, "changing IPV6_V6ONLY after bind");

    got = -1;
    got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len),
              0, "re-read IPV6_V6ONLY after rejected update");
    CHECK(got == 1, "failed IPV6_V6ONLY update preserves the previous value");

    close(fd);
}

static void test_v6only_blocks_mapped_connect(int type, const char *name)
{
    int fd = socket(AF_INET6, type, 0);
    CHECK(fd >= 0, name);
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY for mapped connect test");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(9);
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr.sin6_addr) == 1,
          "build IPv4-mapped connect address");
    CHECK_ERR(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), ENETUNREACH,
              "V6ONLY socket rejects an IPv4-mapped destination");
    if (type == SOCK_DGRAM)
    {
        struct sockaddr_in6 local;
        socklen_t local_len = sizeof(local);
        CHECK_RET(getsockname(fd, (struct sockaddr *)&local, &local_len), 0,
                  "read UDP local port after mapped connect rejection");
        CHECK(local.sin6_port != 0, "UDP mapped connect rejection autobinds a local port");
        int disabled = 0;
        CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), EINVAL,
                  "UDP mapped connect rejection locks IPV6_V6ONLY");
        int got = -1;
        socklen_t got_len = sizeof(got);
        CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
                  "read IPV6_V6ONLY after UDP mapped connect rejection");
        CHECK(got == 1, "failed UDP mapped connect preserves IPV6_V6ONLY");
    }

    close(fd);
}

static void test_v6only_rejects_mapped_bind(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for mapped bind");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY for mapped bind test");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = 0;
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr.sin6_addr) == 1,
          "build IPv4-mapped bind address");
    CHECK_ERR(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), EINVAL,
              "V6ONLY socket rejects an IPv4-mapped bind address");

    close(fd);
}

static void test_v6only_rejects_mapped_sendto(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for mapped sendto");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY for mapped sendto test");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(9);
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr.sin6_addr) == 1,
          "build IPv4-mapped sendto address");
    char payload = 'x';
    CHECK_ERR(sendto(fd, &payload, 1, 0, (struct sockaddr *)&addr, sizeof(addr)),
              ENETUNREACH, "V6ONLY socket rejects an IPv4-mapped sendto destination");
    struct sockaddr_in6 local;
    socklen_t local_len = sizeof(local);
    CHECK_RET(getsockname(fd, (struct sockaddr *)&local, &local_len), 0,
              "read UDP local port after mapped sendto rejection");
    CHECK(local.sin6_port != 0, "UDP mapped sendto rejection autobinds a local port");
    int disabled = 0;
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), EINVAL,
              "UDP mapped sendto rejection locks IPV6_V6ONLY");
    int got = -1;
    socklen_t got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
              "read IPV6_V6ONLY after UDP mapped sendto rejection");
    CHECK(got == 1, "failed UDP mapped sendto preserves IPV6_V6ONLY");

    close(fd);
}

static void test_v6only_zero_allows_mapped_connect(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for V6ONLY=0 mapped connect");
    if (fd < 0)
        return;

    int disabled = 0;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
              0, "keep IPV6_V6ONLY disabled");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(9);
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr.sin6_addr) == 1,
          "build IPv4-mapped connect address for V6ONLY=0");
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    CHECK(rc == 0, "V6ONLY=0 socket still accepts an IPv4-mapped destination");

    close(fd);
}

static void test_v6only_zero_allows_mapped_bind(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for V6ONLY=0 mapped bind");
    if (fd < 0)
        return;

    int disabled = 0;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
              0, "keep IPV6_V6ONLY disabled before mapped bind");

    struct sockaddr_in6 addr;
    build_mapped_loopback(&addr, 0);
    CHECK_RET(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0,
              "V6ONLY=0 socket accepts an IPv4-mapped bind");

    close(fd);
}

static void test_v6only_zero_allows_mapped_sendto(void)
{
    int receiver = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(receiver >= 0, "open IPv4 UDP receiver for mapped sendto");
    if (receiver < 0)
        return;

    struct sockaddr_in receiver_addr;
    memset(&receiver_addr, 0, sizeof(receiver_addr));
    receiver_addr.sin_family = AF_INET;
    receiver_addr.sin_port = 0;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &receiver_addr.sin_addr) == 1,
          "build IPv4 UDP receiver address");
    CHECK_RET(bind(receiver, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr)), 0,
              "bind IPv4 UDP receiver for mapped sendto");
    socklen_t receiver_len = sizeof(receiver_addr);
    CHECK_RET(getsockname(receiver, (struct sockaddr *)&receiver_addr, &receiver_len), 0,
              "read IPv4 UDP receiver port");

    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for V6ONLY=0 mapped sendto");
    if (fd >= 0)
    {
        int disabled = 0;
        CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
                  0, "keep IPV6_V6ONLY disabled before mapped sendto");
        struct sockaddr_in6 dest;
        build_mapped_loopback(&dest, ntohs(receiver_addr.sin_port));
        char payload = 'x';
        ssize_t sent = sendto(fd, &payload, 1, 0, (struct sockaddr *)&dest, sizeof(dest));
        CHECK(sent == 1, "V6ONLY=0 socket sends to an IPv4-mapped loopback destination");
        close(fd);
    }
    close(receiver);
}

static void test_v6only_accept_inherits(void)
{
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(listener >= 0, "open TCP listener for accept inheritance");
    if (listener < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY on listener");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = 0;
    CHECK(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1, "build listener address");
    CHECK_RET(bind(listener, (struct sockaddr *)&addr, sizeof(addr)), 0,
              "bind TCP listener");
    socklen_t addrlen = sizeof(addr);
    CHECK_RET(getsockname(listener, (struct sockaddr *)&addr, &addrlen), 0,
              "read listener port");
    CHECK_RET(listen(listener, 1), 0, "listen on TCP listener");

    int client = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(client >= 0, "open TCP client for accept inheritance");
    if (client >= 0)
    {
        int rc = connect(client, (struct sockaddr *)&addr, sizeof(addr));
        CHECK(rc == 0, "connect TCP client to ::1 listener");
        if (rc == 0)
        {
            int accepted = accept(listener, NULL, NULL);
            CHECK(accepted >= 0, "accept TCP connection");
            if (accepted >= 0)
            {
                int got = -1;
                socklen_t got_len = sizeof(got);
                CHECK_RET(getsockopt(accepted, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len),
                          0, "get accepted socket IPV6_V6ONLY");
                CHECK(got == 1, "accepted socket inherits IPV6_V6ONLY");
                int disabled = 0;
                CHECK_ERR(setsockopt(accepted, IPPROTO_IPV6, IPV6_V6ONLY, &disabled,
                                     sizeof(disabled)),
                          EINVAL, "accepted socket cannot change IPV6_V6ONLY");
                char outbound = 'T';
                char inbound = 0;
                struct sockaddr_in6 mapped;
                build_mapped_loopback(&mapped, 9);
                ssize_t sent = sendto(accepted, &outbound, 1, 0,
                                      (struct sockaddr *)&mapped, sizeof(mapped));
                CHECK(sent == 1, "connected TCP sendto ignores a mapped destination");
                if (sent == 1)
                {
                    ssize_t received = recv(client, &inbound, 1, 0);
                    CHECK(received == 1 && inbound == outbound,
                          "TCP peer receives the byte sent with a mapped destination");
                }
                close(accepted);
            }
        }
        close(client);
    }
    close(listener);
}

static void test_v6only_shutdown_preserves_local_addr(void)
{
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(listener >= 0, "open TCP listener for shutdown local address");
    if (listener < 0)
        return;

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = 0;
    CHECK(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1,
          "build listener address for shutdown local address");
    CHECK_RET(bind(listener, (struct sockaddr *)&addr, sizeof(addr)), 0,
              "bind TCP listener for shutdown local address");
    socklen_t addrlen = sizeof(addr);
    CHECK_RET(getsockname(listener, (struct sockaddr *)&addr, &addrlen), 0,
              "read listener port for shutdown local address");
    CHECK_RET(listen(listener, 1), 0, "listen for shutdown local address");

    int client = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(client >= 0, "open TCP client for shutdown local address");
    if (client >= 0)
    {
        int rc = connect(client, (struct sockaddr *)&addr, sizeof(addr));
        CHECK(rc == 0, "connect TCP client for shutdown local address");
        if (rc == 0)
        {
            int accepted = accept(listener, NULL, NULL);
            CHECK(accepted >= 0, "accept TCP connection for shutdown local address");

            struct sockaddr_in6 before;
            socklen_t before_len = sizeof(before);
            CHECK_RET(getsockname(client, (struct sockaddr *)&before, &before_len), 0,
                      "read local address before shutdown");
            CHECK(before.sin6_port != 0, "connected socket has a local port");

            CHECK_RET(shutdown(client, SHUT_RDWR), 0, "shutdown connected TCP socket");
            struct sockaddr_in6 after;
            socklen_t after_len = sizeof(after);
            CHECK_RET(getsockname(client, (struct sockaddr *)&after, &after_len), 0,
                      "read local address after shutdown");
            CHECK(after.sin6_family == AF_INET6 && after.sin6_port == before.sin6_port &&
                      memcmp(&after.sin6_addr, &before.sin6_addr, sizeof(before.sin6_addr)) == 0,
                  "shutdown preserves the original local address and port");

            int enabled = 1;
            CHECK_ERR(setsockopt(client, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
                      EINVAL, "shutdown leaves IPV6_V6ONLY locked");
            if (accepted >= 0)
                close(accepted);
        }
        close(client);
    }
    close(listener);
}

static void test_v6only_localhost_bind_keeps_reported_address_usable(void)
{
    int receiver = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(receiver >= 0, "open IPv4 UDP receiver for localhost bind");
    if (receiver < 0)
        return;

    struct sockaddr_in receiver_addr;
    memset(&receiver_addr, 0, sizeof(receiver_addr));
    receiver_addr.sin_family = AF_INET;
    receiver_addr.sin_port = 0;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &receiver_addr.sin_addr) == 1,
          "build IPv4 UDP receiver address for localhost bind");
    CHECK_RET(bind(receiver, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr)), 0,
              "bind IPv4 UDP receiver for localhost bind");
    socklen_t receiver_len = sizeof(receiver_addr);
    CHECK_RET(getsockname(receiver, (struct sockaddr *)&receiver_addr, &receiver_len), 0,
              "read IPv4 UDP receiver port for localhost bind");

    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for localhost bind");
    if (fd >= 0)
    {
        int disabled = 0;
        CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
                  0, "keep IPV6_V6ONLY disabled before localhost bind");
        struct sockaddr_in6 addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_port = 0;
        CHECK(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1,
              "build localhost bind address");
        CHECK_RET(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0,
                  "bind the normalized ::1 loopback address");

        int got = -1;
        socklen_t got_len = sizeof(got);
        CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
                  "read IPV6_V6ONLY after localhost bind");
        CHECK(got == 0, "normalized localhost bind does not lock IPV6_V6ONLY");

        struct sockaddr_in6 destination;
        socklen_t destination_len = sizeof(destination);
        CHECK_RET(getsockname(fd, (struct sockaddr *)&destination, &destination_len), 0,
                  "read the address reported for localhost bind");
        struct sockaddr_in6 expected;
        build_mapped_loopback(&expected, ntohs(receiver_addr.sin_port));
        CHECK(destination.sin6_family == AF_INET6 && destination.sin6_port != 0 &&
                  memcmp(&destination.sin6_addr, &expected.sin6_addr, sizeof(expected.sin6_addr)) ==
                      0,
              "localhost bind reports the v4-mapped loopback address");
        destination.sin6_port = receiver_addr.sin_port;
        char payload = 'x';
        CHECK_RET(sendto(fd, &payload, 1, 0, (struct sockaddr *)&destination, sizeof(destination)),
                  1, "sendto to the reported v4-mapped address succeeds");
        close(fd);
    }
    close(receiver);
}

static void test_v6only_udp_send_without_destination_binds(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for destination-less sendto");
    if (fd < 0)
        return;
    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY before destination-less sendto");
    char payload = 'x';
    CHECK_ERR(sendto(fd, &payload, 1, 0, NULL, 0), EDESTADDRREQ,
              "unconnected UDP sendto with no destination");
    struct sockaddr_in6 local;
    socklen_t local_len = sizeof(local);
    CHECK_RET(getsockname(fd, (struct sockaddr *)&local, &local_len), 0,
              "read UDP local port after destination-less sendto");
    CHECK(local.sin6_port != 0, "destination-less UDP sendto autobinds a local port");
    int disabled = 0;
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), EINVAL,
              "destination-less UDP sendto locks IPV6_V6ONLY");
    int got = -1;
    socklen_t got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
              "read IPV6_V6ONLY after destination-less sendto");
    CHECK(got == 1, "failed destination-less sendto preserves IPV6_V6ONLY");
    close(fd);

    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for destination-less write");
    if (fd < 0)
        return;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY before destination-less write");
    errno = 0;
    ssize_t written = write(fd, &payload, 1);
    CHECK(written == -1 && errno == EDESTADDRREQ, "unconnected UDP write with no destination");
    local_len = sizeof(local);
    CHECK_RET(getsockname(fd, (struct sockaddr *)&local, &local_len), 0,
              "read UDP local port after destination-less write");
    CHECK(local.sin6_port != 0, "destination-less UDP write autobinds a local port");
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), EINVAL,
              "destination-less UDP write locks IPV6_V6ONLY");
    got = -1;
    got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
              "read IPV6_V6ONLY after destination-less write");
    CHECK(got == 1, "failed destination-less write preserves IPV6_V6ONLY");
    close(fd);
}

static void test_v6only_listen_implicit_bind_locks(void)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(fd >= 0, "open TCP socket for implicit listen bind");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY before implicit listen bind");
    if (listen(fd, 1) != 0)
    {
        CHECK(0, "listen without explicit bind");
        close(fd);
        return;
    }
    CHECK(1, "listen without explicit bind");

    int disabled = 0;
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
              EINVAL, "listen implicit bind locks IPV6_V6ONLY");

    close(fd);
}

struct controlled_connect_args {
    int fd;
    struct sockaddr_in6 addr;
    int rc;
    int err;
    atomic_int done;
};

static void *controlled_connect_thread(void *arg)
{
    struct controlled_connect_args *args = arg;
    args->rc = connect(args->fd, (struct sockaddr *)&args->addr, sizeof(args->addr));
    args->err = errno;
    atomic_store_explicit(&args->done, 1, memory_order_release);
    return NULL;
}

static void test_v6only_connect_in_progress_locks_shared_fd(void)
{
    int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(ctl >= 0, "open control socket for controllable TCP peer");
    if (ctl < 0)
        return;

    int tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    CHECK(tun >= 0, "open /dev/net/tun for controllable TCP peer");
    if (tun < 0)
    {
        close(ctl);
        return;
    }

    const char *dev = "v6wait0";
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    tun_set_ifname(ifr.ifr_name, dev);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    int tun_rc = ioctl(tun, TUNSETIFF, &ifr);
    CHECK_RET(tun_rc, 0, "create TUN device for controllable TCP peer");
    if (tun_rc != 0)
    {
        close(tun);
        close(ctl);
        return;
    }

    int configured = tun_set_ipv4_addr(ctl, dev, "10.77.0.1") == 0 &&
                     tun_set_up(ctl, dev) == 0 &&
                     tun_route(ctl, dev, SIOCADDRT, "10.77.0.0", "255.255.255.0") == 0;
    CHECK(configured, "configure TUN address, link and route for controllable TCP peer");
    if (!configured)
    {
        close(tun);
        close(ctl);
        return;
    }

    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(fd >= 0, "open TCP socket for controllable in-progress connect");
    if (fd >= 0)
    {
        int disabled = 0;
        CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), 0,
                  "keep IPV6_V6ONLY disabled before controllable connect");

        struct controlled_connect_args args;
        memset(&args, 0, sizeof(args));
        args.fd = fd;
        atomic_init(&args.done, 0);
        args.addr.sin6_family = AF_INET6;
        args.addr.sin6_port = htons(12345);
        CHECK(inet_pton(AF_INET6, "::ffff:10.77.0.2", &args.addr.sin6_addr) == 1,
              "build mapped peer address for controllable connect");

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = noop_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        CHECK_RET(sigaction(SIGUSR1, &sa, NULL), 0,
                  "install non-restarting handler for controlled connect fallback");

        pthread_t thread;
        CHECK_RET(pthread_create(&thread, NULL, controlled_connect_thread, &args), 0,
                  "start blocking connect to controllable peer");

        unsigned char syn[2048];
        int syn_len = -1;
        for (int attempt = 0; attempt < 100 && syn_len < 0; attempt++)
        {
            struct pollfd pfd = {.fd = tun, .events = POLLIN};
            if (poll(&pfd, 1, 3000) != 1 || !(pfd.revents & POLLIN))
                break;
            ssize_t n = read(tun, syn, sizeof(syn));
            if (n <= 0)
                break;
            if (n >= 20 && (syn[0] >> 4) == 4 && syn[9] == IPPROTO_TCP &&
                (size_t)n >= (size_t)(syn[0] & 0x0f) * 4 + 20)
                syn_len = (int)n;
        }
        CHECK(syn_len > 0, "controllable peer receives the client SYN");

        int syn_ok = 0;
        unsigned short client_port = 0;
        unsigned short peer_port = 0;
        uint32_t client_seq = 0;
        if (syn_len > 0)
        {
            size_t tcp_offset = (size_t)(syn[0] & 0x0f) * 4;
            const unsigned char *tcp = syn + tcp_offset;
            client_port = (unsigned short)((tcp[0] << 8) | tcp[1]);
            peer_port = (unsigned short)((tcp[2] << 8) | tcp[3]);
            client_seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
                         ((uint32_t)tcp[6] << 8) | (uint32_t)tcp[7];
            syn_ok = peer_port == 12345 && client_port != 0 && (tcp[13] & 0x02) != 0 &&
                     (tcp[13] & 0x10) == 0;
            CHECK(syn_ok, "parse the client SYN from the controllable peer");
        }

        int still_in_progress = atomic_load_explicit(&args.done, memory_order_acquire) == 0;
        CHECK(syn_ok && still_in_progress,
              "controlled connect stays in progress while the peer withholds a reply");
        if (syn_ok && still_in_progress)
        {
            int enabled = 1;
            CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)), EINVAL,
                      "in-progress connect freezes IPV6_V6ONLY on a shared fd");
            int got = -1;
            socklen_t got_len = sizeof(got);
            CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
                      "read IPV6_V6ONLY while the connect is in progress");
            CHECK(got == 0, "rejected in-progress update preserves IPV6_V6ONLY");
        }

        if (syn_ok)
        {
            unsigned char rst[40];
            memset(rst, 0, sizeof(rst));
            rst[0] = 0x45;
            rst[3] = (unsigned char)sizeof(rst);
            rst[6] = 0x40;
            rst[8] = 64;
            rst[9] = IPPROTO_TCP;
            memcpy(rst + 12, syn + 16, 4);
            memcpy(rst + 16, syn + 12, 4);
            uint16_t ip_sum = checksum_finish(checksum_add(0, rst, 20));
            rst[10] = (unsigned char)(ip_sum >> 8);
            rst[11] = (unsigned char)(ip_sum & 0xff);

            unsigned char *tcp = rst + 20;
            tcp[0] = (unsigned char)(peer_port >> 8);
            tcp[1] = (unsigned char)(peer_port & 0xff);
            tcp[2] = (unsigned char)(client_port >> 8);
            tcp[3] = (unsigned char)(client_port & 0xff);
            uint32_t ack = client_seq + 1;
            tcp[8] = (unsigned char)(ack >> 24);
            tcp[9] = (unsigned char)(ack >> 16);
            tcp[10] = (unsigned char)(ack >> 8);
            tcp[11] = (unsigned char)ack;
            tcp[12] = 0x50;
            tcp[13] = 0x14;
            unsigned char pseudo[12];
            memcpy(pseudo, rst + 12, 8);
            pseudo[8] = 0;
            pseudo[9] = IPPROTO_TCP;
            pseudo[10] = 0;
            pseudo[11] = 20;
            uint16_t tcp_sum =
                checksum_finish(checksum_add(checksum_add(0, pseudo, sizeof(pseudo)), tcp, 20));
            tcp[16] = (unsigned char)(tcp_sum >> 8);
            tcp[17] = (unsigned char)(tcp_sum & 0xff);
            CHECK_RET(write(tun, rst, sizeof(rst)), (ssize_t)sizeof(rst),
                      "inject a TCP RST from the controllable peer");
        }

        int completed = 0;
        for (int i = 0; i < 300; i++)
        {
            if (atomic_load_explicit(&args.done, memory_order_acquire) != 0)
            {
                completed = 1;
                break;
            }
            usleep(10000);
        }
        if (!completed)
        {
            (void)pthread_kill(thread, SIGUSR1);
            for (int i = 0;
                 i < 300 && atomic_load_explicit(&args.done, memory_order_acquire) == 0; i++)
                usleep(10000);
        }
        CHECK_RET(pthread_join(thread, NULL), 0, "join controlled connect thread");
        CHECK(completed, "blocking connect completes after the controlled peer sends RST");
        if (completed)
        {
            CHECK(args.rc == -1, "blocking connect to the controlled peer fails");
            if (args.rc == -1)
                CHECK(args.err == ECONNREFUSED, "controlled TCP peer reports ECONNREFUSED");

            int enabled = 1;
            CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)), 0,
                      "failed controlled connect releases the shared option lock");
            int got = -1;
            socklen_t got_len = sizeof(got);
            CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
                      "read IPV6_V6ONLY after failed controlled connect");
            CHECK(got == 1, "failed controlled connect allows the option to be updated");
        }
        close(fd);
    }

    int removed = tun_route(ctl, dev, SIOCDELRT, "10.77.0.0", "255.255.255.0") == 0;
    CHECK_CLEANUP(removed, "delete owned 10.77.0.0/24 route on the controllable TUN device");
    close(tun);
    close(ctl);
}

static void test_v6only_failed_connect_does_not_bind(void)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(fd >= 0, "open TCP socket for rejected mapped connect");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)), 0,
              "enable IPV6_V6ONLY before rejected mapped connect");
    struct sockaddr_in6 addr;
    build_mapped_loopback(&addr, 9);
    CHECK_ERR(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), ENETUNREACH,
              "V6ONLY socket rejects mapped connect before start");
    struct sockaddr_in6 local;
    socklen_t local_len = sizeof(local);
    CHECK_RET(getsockname(fd, (struct sockaddr *)&local, &local_len), 0,
              "read TCP local address after rejected mapped connect");
    CHECK(local.sin6_port == 0, "TCP pre-start rejection does not allocate a local port");

    int disabled = 0;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), 0,
              "rejected connect leaves socket unbound for option updates");
    close(fd);
}

struct blocking_connect_args {
    int fd;
    struct sockaddr_in6 addr;
    int rc;
    int err;
};

static void *blocking_connect_thread(void *arg)
{
    struct blocking_connect_args *args = arg;
    args->rc = connect(args->fd, (struct sockaddr *)&args->addr, sizeof(args->addr));
    args->err = errno;
    return NULL;
}

static void test_v6only_blocking_connect_failure_releases_lock(void)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(fd >= 0, "open TCP socket for blocking connect");
    if (fd < 0)
        return;

    int disabled = 0;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), 0,
              "keep IPV6_V6ONLY disabled before blocking connect");
    struct blocking_connect_args args = {.fd = fd, .rc = 0, .err = 0};
    build_mapped_loopback(&args.addr, 9);

    pthread_t thread;
    CHECK_RET(pthread_create(&thread, NULL, blocking_connect_thread, &args), 0,
              "start blocking connect thread");
    CHECK_RET(pthread_join(thread, NULL), 0, "join blocking connect thread");
    CHECK(args.rc == -1, "blocking connect to closed loopback port fails");

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)), 0,
              "failed blocking connect releases its automatic port");
    int got = -1;
    socklen_t got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
              "read IPV6_V6ONLY after failed blocking connect");
    CHECK(got == 1, "failed blocking connect allows the option to be updated");
    close(fd);
}

static void test_v6only_failed_nonblocking_connect_releases_lock(void)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(fd >= 0, "open TCP socket for nonblocking connect");
    if (fd < 0)
        return;
    int disabled = 0;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)), 0,
              "keep IPV6_V6ONLY disabled before nonblocking connect");
    set_nonblocking(fd);
    struct sockaddr_in6 addr;
    build_mapped_loopback(&addr, 9);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    CHECK(rc == -1 && errno == EINPROGRESS, "nonblocking connect starts in progress");

    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    int ready = poll(&pfd, 1, 5000);
    CHECK(ready == 1, "nonblocking connect reaches a terminal result");
    int error = 0;
    socklen_t error_len = sizeof(error);
    CHECK_RET(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len), 0,
              "read nonblocking connect result");
    CHECK(error == ECONNREFUSED, "nonblocking loopback connect reports ECONNREFUSED");

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)), 0,
              "failed nonblocking connect releases its automatic port");
    int got = -1;
    socklen_t got_len = sizeof(got);
    CHECK_RET(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &got, &got_len), 0,
              "read IPV6_V6ONLY after failed nonblocking connect");
    CHECK(got == 1, "failed nonblocking connect allows the option to be updated");
    close(fd);
}

static void test_v6only_mapped_bind_vs_set_race(void)
{
    for (int i = 0; i < 32; i++)
    {
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        CHECK(fd >= 0, "open UDP socket for bind/set race");
        if (fd < 0)
            return;

        atomic_int start = 0;
        struct bind_race_args bind_args = {.fd = fd, .start = &start, .rc = 0, .err = 0};
        struct bind_race_args set_args = {.fd = fd, .start = &start, .rc = 0, .err = 0};
        build_mapped_loopback(&bind_args.addr, 0);
        pthread_t bind_thread;
        pthread_t set_thread;
        CHECK_RET(pthread_create(&bind_thread, NULL, bind_race_thread, &bind_args), 0,
                  "start mapped bind thread");
        CHECK_RET(pthread_create(&set_thread, NULL, set_race_thread, &set_args), 0,
                  "start IPV6_V6ONLY thread");
        atomic_store(&start, 1);
        CHECK_RET(pthread_join(bind_thread, NULL), 0, "join mapped bind thread");
        CHECK_RET(pthread_join(set_thread, NULL), 0, "join IPV6_V6ONLY thread");

        int bind_ok = bind_args.rc == 0;
        int set_ok = set_args.rc == 0;
        CHECK(bind_ok != set_ok, "mapped bind and V6ONLY=1 both succeed");
        if (!bind_ok)
            CHECK(bind_args.err == EINVAL, "losing mapped bind reports EINVAL");
        if (!set_ok)
            CHECK(set_args.err == EINVAL, "losing V6ONLY update reports EINVAL");
        close(fd);
    }
}

static void test_v6only_sendto_implicit_bind_locks(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for implicit sendto bind");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY before implicit sendto bind");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(9);
    CHECK(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1, "build sendto address");
    char payload = 'x';
    ssize_t sent = sendto(fd, &payload, 1, 0, (struct sockaddr *)&addr, sizeof(addr));
    CHECK(sent == 1, "sendto without explicit bind");
    if (sent != 1)
    {
        close(fd);
        return;
    }

    int disabled = 0;
    CHECK_ERR(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &disabled, sizeof(disabled)),
              EINVAL, "sendto implicit bind locks IPV6_V6ONLY");

    close(fd);
}

static void test_v6only_rejects_sockaddr_in_sendto(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "open UDP socket for AF_INET sendto");
    if (fd < 0)
        return;

    int enabled = 1;
    CHECK_RET(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)),
              0, "enable IPV6_V6ONLY for AF_INET sendto");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9);
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1,
          "build AF_INET sendto address");
    char payload = 'x';
    CHECK_ERR(sendto(fd, &payload, 1, 0, (struct sockaddr *)&addr, sizeof(addr)),
              ENETUNREACH, "V6ONLY socket rejects AF_INET sendto destination");

    close(fd);
}

int main(void)
{
    TEST_START("IPV6_V6ONLY socket option state and lifecycle");

    test_v6only_bound_socket(SOCK_DGRAM, "open UDP AF_INET6 socket");
    test_v6only_bound_socket(SOCK_STREAM, "open TCP AF_INET6 socket");
    test_v6only_blocks_mapped_connect(SOCK_DGRAM, "open UDP AF_INET6 socket for connect");
    test_v6only_blocks_mapped_connect(SOCK_STREAM, "open TCP AF_INET6 socket for connect");
    test_v6only_rejects_mapped_bind();
    test_v6only_rejects_mapped_sendto();
    test_v6only_rejects_sockaddr_in_sendto();
    test_v6only_zero_allows_mapped_connect();
    test_v6only_zero_allows_mapped_bind();
    test_v6only_zero_allows_mapped_sendto();
    test_v6only_accept_inherits();
    test_v6only_shutdown_preserves_local_addr();
    test_v6only_localhost_bind_keeps_reported_address_usable();
    test_v6only_udp_send_without_destination_binds();
    test_v6only_listen_implicit_bind_locks();
    test_v6only_sendto_implicit_bind_locks();
    test_v6only_connect_in_progress_locks_shared_fd();
    test_v6only_failed_connect_does_not_bind();
    test_v6only_blocking_connect_failure_releases_lock();
    test_v6only_failed_nonblocking_connect_releases_lock();
    test_v6only_mapped_bind_vs_set_race();

    TEST_DONE();
}
