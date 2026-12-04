/* A program that speaks to itself over the network. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "ws2_32")

static struct sockaddr_in at(const char *host, int port) {
    struct sockaddr_in a = {AF_INET};
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(host);
    return a;
}

static void say(const char *what, long long result) {
    printf("%s: %lld", what, result);
    if (result < 0) printf(", error %d", WSAGetLastError());
    printf("\n");
}

static void texts(void) {
    static const char *const old[] = {"1.2.3.4", "1.2.3", "1.2", "16909060", "0x7f.1", "010.1.1.1", "1.2.3.256", "", " ",
                                      "1.2.3.4 x", "1.2.3.4x", "a", "1..2", "1.2.3.4.5", "255.255.255.255", "0x", "256.1"};
    static const char *const v6[] = {"::", "::1", "1::", "1:2:3:4:5:6:7:8", "2001:db8::ff00:42:8329", "::ffff:1.2.3.4",
                                     "::1.2.3.4", "1:0:0:2:0:0:0:3", "1:0:2:3:4:5:6:7", "x::", "1::2::3", "1:2:3", ":1:2:3:4:5:6:7",
                                     "12345::", "fe80::1%4", "0:0:0:0:0:0:1:0", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "",
                                     "1:2:3:4:5:6:1.2.3.4", "::ffff:0:1.2.3.4", "fe80::5efe:1.2.3.4", "::0200:5efe:1.2.3.4"};
    char text[64];
    BYTE address[16];
    int i;
    for (i = 0; i < sizeof old / sizeof *old; i++)
        printf("[%s] %08lx %d\n", old[i], inet_addr(old[i]), inet_pton(AF_INET, old[i], address));
    for (i = 0; i < sizeof v6 / sizeof *v6; i++) {
        int result = inet_pton(AF_INET6, v6[i], address);
        printf("[%s] %d %s\n", v6[i], result, result == 1 ? inet_ntop(AF_INET6, address, text, sizeof text) : "");
    }
    printf("%s %x %lx\n", inet_ntoa(at("9.8.7.6", 0).sin_addr), htons(0x1234), ntohl(0x12345678));
    WSASetLastError(0);
    printf("%d", inet_ntop(AF_INET, "\1\2\3\4", text, 7) != NULL);
    printf(" %d", WSAGetLastError());
    printf(" %d %s\n", inet_ntop(AF_INET, "\1\2\3\4", text, 8) != NULL, text);
    printf("%d", inet_pton(7, "1.2.3.4", address));
    printf(" %d\n", WSAGetLastError());
}

static void start(void) {
    static const WORD versions[] = {0, 0x100, 0x101, 0x201, 0x002, 0x102, 0x202, 0x303};
    WSADATA data;
    SOCKET s;
    int i;
    WSASetLastError(0);
    s = socket(AF_INET, SOCK_STREAM, 0);
    say("too early", (long long)(INT_PTR)s);
    say("cleanup", WSACleanup());
    for (i = 0; i < 8; i++) {
        int result;
        memset(&data, 0x55, sizeof data);
        result = WSAStartup(versions[i], &data);
        printf("%x: %d", versions[i], result);
        if (!result) {
            printf(" %x %x [%s] [%s] %d %d", data.wVersion, data.wHighVersion, data.szDescription, data.szSystemStatus,
                   data.iMaxSockets, data.iMaxUdpDg);
            WSACleanup();
        }
        printf("\n");
    }
    WSAStartup(MAKEWORD(2, 2), &data);
}

static void names(void) {
    static const char *const services[] = {"http", "HTTPS", "80", "ftp", "nothing", "domain"};
    struct addrinfo hints = {0}, *found;
    struct hostent *host = gethostbyname("127.0.0.1");
    struct servent *service;
    struct sockaddr_in a = at("127.0.0.1", 443);
    char name[64], port[64];
    int i;
    printf("%s %d %d %s %d\n", host->h_name, host->h_addrtype, host->h_length,
           inet_ntoa(*(struct in_addr *)host->h_addr_list[0]), host->h_addr_list[1] == NULL);
    host = gethostbyname("localhost");
    printf("%s\n", host ? inet_ntoa(*(struct in_addr *)host->h_addr_list[0]) : "none");
    hints.ai_family = AF_INET;
    for (i = 0; i < 6; i++) {
        int result;
        hints.ai_socktype = i & 1 ? SOCK_STREAM : 0;
        hints.ai_protocol = i & 1 ? IPPROTO_TCP : 0;
        hints.ai_flags = i == 2 ? AI_PASSIVE : i == 3 ? AI_CANONNAME : 0;
        result = getaddrinfo(i == 2 ? NULL : "127.0.0.1", services[i], &hints, &found);
        printf("%s: %d", services[i], result);
        if (!result) {
            struct sockaddr_in *own = (struct sockaddr_in *)found->ai_addr;
            printf(" %x %d %d %d %d %s:%d %s", found->ai_flags & ~AI_CANONNAME, found->ai_family, found->ai_socktype,
                   found->ai_protocol, (int)found->ai_addrlen, inet_ntoa(own->sin_addr), ntohs(own->sin_port),
                   found->ai_canonname ? found->ai_canonname : "");
            freeaddrinfo(found);
        }
        printf("\n");
    }
    hints.ai_flags = AI_NUMERICHOST;
    printf("%d %d\n", getaddrinfo("localhost", "80", &hints, &found), getaddrinfo(NULL, NULL, &hints, &found));
    printf("%d", getnameinfo((struct sockaddr *)&a, sizeof a, name, 64, port, 64, NI_NUMERICHOST));
    printf(" %s %s\n", name, port);
    printf("%d", getnameinfo((struct sockaddr *)&a, sizeof a, name, 64, port, 64, NI_NUMERICHOST | NI_NUMERICSERV));
    printf(" %s %s\n", name, port);
    service = getservbyname("https", "tcp");
    printf("%s %d %s\n", service->s_name, ntohs(service->s_port), service->s_proto);
    say("no service", getservbyname("nothing", NULL) ? 0 : -1);
}

static void show(const char *what, SOCKET s, int other) {
    struct sockaddr_in a = {0};
    int size = sizeof a, result = other ? getpeername(s, (struct sockaddr *)&a, &size) : getsockname(s, (struct sockaddr *)&a, &size);
    say(what, result);
    if (!result) printf("  %s %d, %d\n", inet_ntoa(a.sin_addr), a.sin_port != 0, size);
}

static int ready(SOCKET s, int how, int ms) {
    struct timeval limit = {0, ms * 1000};
    fd_set set;
    int result;
    FD_ZERO(&set);
    FD_SET(s, &set);
    result = select(0, how == 0 ? &set : NULL, how == 1 ? &set : NULL, how == 2 ? &set : NULL, &limit);
    return result * 10 + (FD_ISSET(s, &set) != 0);
}

static SOCKET server;
static struct sockaddr_in place;

static void errors(void) {
    struct sockaddr_in a = at("127.0.0.1", 0);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    char data[8];
    int size = 4, value = 0;
    say("bad socket", send(77, "a", 1, 0));
    say("send", send(s, "a", 1, 0));
    say("recv", recv(s, data, 8, 0));
    say("shutdown", shutdown(s, SD_SEND));
    say("listen", listen(s, 1));
    say("accept", (long long)(INT_PTR)accept(s, NULL, NULL));
    show("name", s, 0);
    show("peer", s, 1);
    say("kind", (long long)(INT_PTR)socket(AF_INET, SOCK_STREAM, IPPROTO_UDP));
    say("family", (long long)(INT_PTR)socket(99, SOCK_STREAM, 0));
    say("bind", bind(s, (struct sockaddr *)&a, sizeof a));
    say("again", bind(s, (struct sockaddr *)&a, sizeof a));
    a = at("8.8.8.8", 0);
    say("close", closesocket(s));
    s = socket(AF_INET, SOCK_STREAM, 0);
    say("elsewhere", bind(s, (struct sockaddr *)&a, sizeof a));
    say("short", bind(s, (struct sockaddr *)&a, 8));
    say("option", getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&value, &size));
    printf("%d %d\n", value, size);
    value = 1;
    say("set", setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&value, 4));
    value = 5;
    say("get", getsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&value, &size));
    printf("%d\n", value);
    say("select", select(0, NULL, NULL, NULL, NULL));
    say("close", closesocket(s));
    say("close", closesocket(s));
}

static void streams(void) {
    SOCKET client, other;
    struct sockaddr_in a = at("127.0.0.1", 0);
    int size = sizeof a, i;
    u_long on = 1;
    char data[32] = {0};
    server = socket(AF_INET, SOCK_STREAM, 0);
    bind(server, (struct sockaddr *)&a, sizeof a);
    say("listen", listen(server, 5));
    getsockname(server, (struct sockaddr *)&place, &size);
    printf("ready %d\n", ready(server, 0, 10));
    client = socket(AF_INET, SOCK_STREAM, 0);
    say("connect", connect(client, (struct sockaddr *)&place, sizeof place));
    say("again", connect(client, (struct sockaddr *)&place, sizeof place));
    printf("ready %d\n", ready(server, 0, 1000));
    say("write first", send(client, "early", 5, 0));
    other = accept(server, (struct sockaddr *)&a, &size);
    printf("accepted %d %s %d\n", other != INVALID_SOCKET, inet_ntoa(a.sin_addr), size);
    show("name", client, 0);
    show("peer", other, 1);
    printf("ready %d %d %d\n", ready(other, 0, 1000), ready(other, 1, 10), ready(other, 2, 10));
    say("peek", recv(other, data, 3, MSG_PEEK));
    say("recv", recv(other, data, 3, 0));
    printf("%s\n", data);
    say("rest", recv(other, data, 32, 0));
    ioctlsocket(other, FIONBIO, &on);
    say("nothing", recv(other, data, 32, 0));
    on = 0;
    ioctlsocket(other, FIONBIO, &on);
    say("back", send(other, "hello", 5, 0));
    say("more", send(other, " you", 4, 0));
    say("all", recv(client, data, 9, MSG_WAITALL));
    printf("%.9s\n", data);
    say("shutdown", shutdown(client, SD_SEND));
    say("send", send(client, "a", 1, 0));
    say("end", recv(other, data, 32, 0));
    say("end", recv(other, data, 32, 0));
    say("still", send(other, "x", 1, 0));
    say("close", closesocket(other));
    say("x", recv(client, data, 32, 0));
    say("end", recv(client, data, 32, 0));
    say("close", closesocket(client));

    on = 1;
    ioctlsocket(server, FIONBIO, &on);
    say("nobody", (long long)(INT_PTR)accept(server, NULL, NULL));
    client = socket(AF_INET, SOCK_STREAM, 0);
    ioctlsocket(client, FIONBIO, &on);
    say("connect", connect(client, (struct sockaddr *)&place, sizeof place));
    printf("ready %d\n", ready(client, 1, 1000));
    size = 4;
    say("error", getsockopt(client, SOL_SOCKET, SO_ERROR, (char *)&i, &size));
    printf("%d\n", i);
    say("close", closesocket(client));
    say("close", closesocket(server));
}

static void datagrams(void) {
    SOCKET one = socket(AF_INET, SOCK_DGRAM, 0), other = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = at("127.0.0.1", 0), from = {0};
    int size = sizeof a, value = 20;
    char data[32] = {0};
    say("early", recvfrom(one, data, 32, 0, NULL, NULL));
    bind(one, (struct sockaddr *)&a, sizeof a);
    getsockname(one, (struct sockaddr *)&a, &size);
    say("nowhere", send(other, "a", 1, 0));
    say("sendto", sendto(other, "first", 5, 0, (struct sockaddr *)&a, sizeof a));
    say("sendto", sendto(other, "second", 6, 0, (struct sockaddr *)&a, sizeof a));
    say("recvfrom", recvfrom(one, data, 32, 0, (struct sockaddr *)&from, &size));
    printf("%s %s %d\n", data, inet_ntoa(from.sin_addr), size);
    say("small", recvfrom(one, data, 3, 0, NULL, NULL));
    printf("%s\n", data);
    setsockopt(one, SOL_SOCKET, SO_RCVTIMEO, (char *)&value, 4);
    say("late", recvfrom(one, data, 32, 0, NULL, NULL));
    say("back", sendto(one, "answer", 6, 0, (struct sockaddr *)&from, sizeof from));
    say("recv", recv(other, data, 32, 0));
    say("connect", connect(other, (struct sockaddr *)&a, sizeof a));
    say("send", send(other, "third", 5, 0));
    say("recv", recv(one, data, 32, 0));
    closesocket(one);
    closesocket(other);
}

static DWORD WINAPI echo(void *unused) {
    SOCKET s = accept(server, NULL, NULL);
    char data[16];
    int count;
    while ((count = recv(s, data, sizeof data, 0)) > 0) send(s, data, count, 0);
    closesocket(s);
    return 0;
}

static void threads(void) {
    struct sockaddr_in a = at("127.0.0.1", 0);
    int size = sizeof a, i, total = 0;
    HANDLE thread;
    SOCKET client;
    char data[40];
    server = socket(AF_INET, SOCK_STREAM, 0);
    bind(server, (struct sockaddr *)&a, sizeof a);
    listen(server, 5);
    getsockname(server, (struct sockaddr *)&place, &size);
    thread = CreateThread(NULL, 0, echo, NULL, 0, NULL);
    client = socket(AF_INET, SOCK_STREAM, 0);
    connect(client, (struct sockaddr *)&place, sizeof place);
    for (i = 0; i < 5; i++) {
        memset(data, 'a' + i, sizeof data);
        send(client, data, sizeof data, 0);
        memset(data, 0, sizeof data);
        total += recv(client, data, sizeof data, MSG_WAITALL);
        printf("%.40s\n", data);
    }
    shutdown(client, SD_SEND);
    say("end", recv(client, data, sizeof data, 0));
    WaitForSingleObject(thread, INFINITE);
    printf("%d\n", total);
}

int main(void) {
    texts();
    start();
    names();
    errors();
    streams();
    datagrams();
    threads();
    say("cleanup", WSACleanup());
    say("cleanup", WSACleanup());
    return 0;
}
