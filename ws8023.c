#define _POSIX_C_SOURCE 200112L
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static void sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    size_t new_len = len + 1;
    while (new_len % 64 != 56) new_len++;
    uint8_t *msg = calloc(new_len + 8, 1);
    memcpy(msg, data, len);
    msg[len] = 0x80;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) msg[new_len + i] = (uint8_t)(bit_len >> ((7 - i) * 8));
    for (size_t offset = 0; offset < new_len + 8; offset += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)msg[offset + i*4] << 24) |
                   ((uint32_t)msg[offset + i*4 + 1] << 16) |
                   ((uint32_t)msg[offset + i*4 + 2] << 8) |
                   ((uint32_t)msg[offset + i*4 + 3]);
        }
        for (int i = 16; i < 80; i++) {
            uint32_t x = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16];
            w[i] = (x << 1) | (x >> 31);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(msg);
    uint32_t h[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; i++) {
        out[i*4] = (uint8_t)(h[i] >> 24);
        out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);
        out[i*4+3] = (uint8_t)(h[i]);
    }
}

static void b64(const uint8_t *in, size_t len, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t a = i < len ? in[i++] : 0;
        uint32_t b = i < len ? in[i++] : 0;
        uint32_t c = i < len ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = T[(triple >> 18) & 63];
        out[j++] = T[(triple >> 12) & 63];
        out[j++] = T[(triple >> 6) & 63];
        out[j++] = T[triple & 63];
    }
    if (len % 3 == 1) { out[j-2] = '='; out[j-1] = '='; }
    else if (len % 3 == 2) { out[j-1] = '='; }
    out[j] = '\0';
}

static int send_ws_frame(int fd, const uint8_t *payload, size_t len) {
    uint8_t hdr[10];
    size_t hlen = 0;
    hdr[hlen++] = 0x81;
    if (len < 126) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 65535) {
        hdr[hlen++] = 126;
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)(len & 0xff);
    } else {
        hdr[hlen++] = 127;
        for (int i = 7; i >= 0; i--) hdr[hlen++] = (uint8_t)((len >> (i * 8)) & 0xff);
    }
    if (send(fd, hdr, hlen, 0) < 0) return -1;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, payload + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int parse_host_port(const char *s, char *ip, size_t ipsz, int *port) {
    const char *colon = strrchr(s, ':');
    if (!colon) return -1;
    size_t n = (size_t)(colon - s);
    if (n == 0 || n >= ipsz) return -1;
    memcpy(ip, s, n);
    ip[n] = '\0';
    *port = atoi(colon + 1);
    return (*port > 0 && *port < 65536) ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *listen_arg = (argc > 1) ? argv[1] : "127.0.0.1:8023";
    const char *target_arg = (argc > 2) ? argv[2] : "127.0.0.1:23";
    char lip[64], tip[64];
    int lport = 8023, tport = 23;
    if (parse_host_port(listen_arg, lip, sizeof(lip), &lport) < 0 ||
        parse_host_port(target_arg, tip, sizeof(tip), &tport) < 0) return 1;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)lport);
    inet_pton(AF_INET, lip, &addr.sin_addr);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 16) < 0) return 1;

    while (1) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            char req[4096];
            int rlen = recv(cli, req, sizeof(req) - 1, 0);
            if (rlen <= 0) { close(cli); _exit(0); }
            req[rlen] = '\0';
            char key[128] = {0};
            char *line = strtok(req, "\r\n");
            while (line) {
                if (strncasecmp(line, "Sec-WebSocket-Key:", 18) == 0) {
                    char *p = line + 18;
                    while (*p == ' ' || *p == '\t') p++;
                    snprintf(key, sizeof(key), "%s", p);
                    size_t kl = strlen(key);
                    while (kl > 0 && isspace((unsigned char)key[kl - 1])) key[--kl] = '\0';
                }
                line = strtok(NULL, "\r\n");
            }
            if (!key[0]) { close(cli); _exit(0); }
            char combo[256];
            snprintf(combo, sizeof(combo), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
            uint8_t digest[20];
            sha1((const uint8_t *)combo, strlen(combo), digest);
            char accept_b64[64];
            b64(digest, 20, accept_b64);
            char resp[512];
            int mlen = snprintf(resp, sizeof(resp),
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: %s\r\n\r\n", accept_b64);
            send(cli, resp, (size_t)mlen, 0);

            int tfd = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in taddr = {0};
            taddr.sin_family = AF_INET;
            taddr.sin_port = htons((uint16_t)tport);
            inet_pton(AF_INET, tip, &taddr.sin_addr);
            if (connect(tfd, (struct sockaddr *)&taddr, sizeof(taddr)) < 0) {
                close(tfd); close(cli); _exit(0);
            }

            uint8_t wsbuf[8192];
            size_t wsused = 0;
            while (1) {
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(cli, &rfds);
                FD_SET(tfd, &rfds);
                int maxfd = (cli > tfd ? cli : tfd) + 1;
                if (select(maxfd, &rfds, NULL, NULL, NULL) <= 0) break;

                if (FD_ISSET(tfd, &rfds)) {
                    uint8_t tbuf[4096];
                    ssize_t n = recv(tfd, tbuf, sizeof(tbuf), 0);
                    if (n <= 0) break;
                    if (send_ws_frame(cli, tbuf, (size_t)n) < 0) break;
                }

                if (FD_ISSET(cli, &rfds)) {
                    ssize_t n = recv(cli, wsbuf + wsused, sizeof(wsbuf) - wsused, 0);
                    if (n <= 0) break;
                    wsused += (size_t)n;
                    while (wsused >= 2) {
                        uint8_t b0 = wsbuf[0], b1 = wsbuf[1];
                        int op = b0 & 0x0f;
                        int masked = (b1 & 0x80) != 0;
                        uint64_t plen = b1 & 0x7f;
                        size_t pos = 2;
                        if (plen == 126) {
                            if (wsused < 4) break;
                            plen = ((uint64_t)wsbuf[2] << 8) | wsbuf[3];
                            pos = 4;
                        } else if (plen == 127) {
                            if (wsused < 10) break;
                            plen = 0;
                            for (int i = 0; i < 8; i++) plen = (plen << 8) | wsbuf[2 + i];
                            pos = 10;
                        }
                        uint8_t mask[4] = {0};
                        if (masked) {
                            if (wsused < pos + 4) break;
                            memcpy(mask, wsbuf + pos, 4);
                            pos += 4;
                        }
                        if (wsused < pos + plen) break;
                        if (op == 8) { wsused = 0; goto done; }
                        if (op == 9) {
                            uint8_t pong[2] = {0x8a, 0x00};
                            send(cli, pong, 2, 0);
                        } else if (op == 1 || op == 2) {
                            for (uint64_t i = 0; i < plen; i++) {
                                uint8_t ch = wsbuf[pos + i] ^ (masked ? mask[i % 4] : 0);
                                send(tfd, &ch, 1, 0);
                            }
                        }
                        size_t frame_total = pos + (size_t)plen;
                        memmove(wsbuf, wsbuf + frame_total, wsused - frame_total);
                        wsused -= frame_total;
                    }
                }
            }
        done:
            close(tfd);
            close(cli);
            _exit(0);
        }
        close(cli);
    }
}
