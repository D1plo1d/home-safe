// Plugs a USB device that another computer has over USB/IP into this one:
//   plug <address> <port>
// The kernel does the rest, once it is given the connection.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void all(int from, unsigned char *to, size_t len) {
    while (len) {
        ssize_t n = read(from, to, len);
        if (n <= 0) { fprintf(stderr, "plug: it hung up\n"); exit(1); }
        to += n; len -= n;
    }
}

int main(int count, char **words) {
    struct sockaddr_in at = { .sin_family = AF_INET };
    if (count != 3 || !inet_aton(words[1], &at.sin_addr)) return 2;
    at.sin_port = htons(atoi(words[2]));
    int s = socket(AF_INET, SOCK_STREAM, 0), yes = 1;
    if (connect(s, (void *)&at, sizeof at)) { perror("plug"); return 1; }
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes);
    unsigned char ask[40] = { 1, 0x11, 0x80, 3 }, answer[8 + 312];
    memcpy(ask + 8, "1-1", 3);
    if (write(s, ask, sizeof ask) != sizeof ask) return 1;
    all(s, answer, sizeof answer);
    char text[64];
    // The first of the ports for high speed; bus 1, device 1; high speed is 3.
    int len = snprintf(text, sizeof text, "0 %d %u 3", s, 1u << 16 | 1);
    int attach = open("/sys/devices/platform/vhci_hcd.0/attach", O_WRONLY);
    if (attach < 0 || write(attach, text, len) != len) { perror("plug: attach"); return 1; }
    return 0;
}
