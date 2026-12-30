#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- QSEECom / DMA-BUF definitions (Portal 8.0.0, bengal_515) ---- */
#define DMA_HEAP_DEV "/dev/dma_heap/qcom,qseecom"
#define QSEECOM_DEV "/dev/qseecom"

#define QSEECOM_IOCTL_SET_MEM_PARAM_REQ 0xc0189708UL
#define QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ 0xc004970aUL
#define QSEECOM_IOCTL_APP_LOADED_QUERY_REQ 0xc048970fUL
#define QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ 0xc0409723UL
#define DMA_HEAP_IOCTL_ALLOC 0xc0184800UL
#define DMA_BUF_IOCTL_SYNC 0x40086200UL

#define KM_SB_SIZE 0xa000
#define KM_STATE_SIZE 0x1000
#define KM_CMD_READ_DEVICE_STATE 0x0202
#define KM_CMD_WRITE_DEVICE_STATE 0x0203
#define KM_CMD_RESP_OFF 64

struct dma_heap_allocation_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};
struct dma_buf_sync { uint64_t flags; };
struct qseecom_set_sb_mem_param_req {
    int32_t ifd_data_fd;
    uint32_t pad0;
    uint64_t virt_sb_base;
    uint32_t sb_len;
    uint32_t pad1;
};
struct qseecom_qseos_app_load_query {
    uint8_t app_name[64];
    uint32_t app_id;
    uint32_t app_arch;
};
struct qseecom_ion_fd_data { int32_t fd; uint32_t cmd_buf_offset; };
struct qseecom_send_modfd_cmd_req {
    uint64_t cmd_req_buf;
    uint32_t cmd_req_len;
    uint32_t pad0;
    uint64_t resp_buf;
    uint32_t resp_len;
    struct qseecom_ion_fd_data ifd_data[4];
    uint32_t pad1;
};
struct dma_buf { int fd; uint8_t *addr; size_t len; };
struct state_ctx {
    int qfd;
    uint32_t qver;
    struct dma_buf sb;
    struct dma_buf st;
};

_Static_assert(sizeof(struct dma_heap_allocation_data) == 0x18, "dma_heap_allocation_data");
_Static_assert(sizeof(struct dma_buf_sync) == 0x08, "dma_buf_sync");
_Static_assert(sizeof(struct qseecom_set_sb_mem_param_req) == 0x18, "set_sb_mem_param_req");
_Static_assert(sizeof(struct qseecom_qseos_app_load_query) == 0x48, "app_load_query");
_Static_assert(sizeof(struct qseecom_send_modfd_cmd_req) == 0x40, "send_modfd_cmd_req");

static inline uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void dma_buf_free(struct dma_buf *b) {
    if (b->addr && b->addr != MAP_FAILED) munmap(b->addr, b->len);
    if (b->fd >= 0) close(b->fd);
    b->addr = NULL; b->fd = -1; b->len = 0;
}
static int dma_buf_alloc(size_t req_len, struct dma_buf *out) {
    size_t alloc_len = (req_len + 4095) & ~(size_t)4095;
    int heap = open(DMA_HEAP_DEV, O_RDWR | O_CLOEXEC);
    if (heap < 0) return -1;
    struct dma_heap_allocation_data req;
    memset(&req, 0, sizeof(req));
    req.len = alloc_len;
    req.fd_flags = O_RDWR | O_CLOEXEC;
    if (ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &req) != 0) {
        int e = errno; close(heap); errno = e; return -1;
    }
    close(heap);
    void *p = mmap(NULL, alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, (int)req.fd, 0);
    if (p == MAP_FAILED) {
        int e = errno; close((int)req.fd); errno = e; return -1;
    }
    out->fd = (int)req.fd; out->addr = (uint8_t *)p; out->len = alloc_len;
    memset(out->addr, 0, out->len);
    return 0;
}
static int dma_sync(struct dma_buf *b, uint64_t flag) {
    struct dma_buf_sync s; s.flags = flag | 3;
    return ioctl(b->fd, DMA_BUF_IOCTL_SYNC, &s);
}

static int state_ctx_open(struct state_ctx *c) {
    memset(c, 0, sizeof(*c));
    c->qfd = -1; c->sb.fd = -1; c->st.fd = -1;
    c->qfd = open(QSEECOM_DEV, O_RDWR | O_CLOEXEC);
    if (c->qfd < 0) return -errno;
    if (ioctl(c->qfd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, &c->qver) != 0) {
        int e = errno; close(c->qfd); c->qfd = -1; return -e;
    }
    struct qseecom_qseos_app_load_query qry;
    memset(&qry, 0, sizeof(qry));
    memcpy(qry.app_name, "keymaster64", 11);
    errno = 0;
    int qrc = ioctl(c->qfd, QSEECOM_IOCTL_APP_LOADED_QUERY_REQ, &qry);
    int qerr = errno;
    if ((qrc != 0 && qerr != EEXIST) || qry.app_id == 0) {
        close(c->qfd); c->qfd = -1;
        return -ENOENT;
    }
    if (dma_buf_alloc(KM_SB_SIZE, &c->sb) != 0) {
        int e = errno; close(c->qfd); c->qfd = -1; return -e;
    }
    if (dma_buf_alloc(KM_STATE_SIZE, &c->st) != 0) {
        int e = errno; dma_buf_free(&c->sb); close(c->qfd); c->qfd = -1; return -e;
    }
    struct qseecom_set_sb_mem_param_req mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.ifd_data_fd = c->sb.fd;
    mreq.virt_sb_base = (uint64_t)(uintptr_t)c->sb.addr;
    mreq.sb_len = KM_SB_SIZE;
    if (ioctl(c->qfd, QSEECOM_IOCTL_SET_MEM_PARAM_REQ, &mreq) != 0) {
        int e = errno;
        dma_buf_free(&c->st); dma_buf_free(&c->sb); close(c->qfd); c->qfd = -1;
        return -e;
    }
    return 0;
}
static void state_ctx_close(struct state_ctx *c) {
    dma_buf_free(&c->st);
    dma_buf_free(&c->sb);
    if (c->qfd >= 0) close(c->qfd);
    c->qfd = -1;
}
static int state_send_cmd(struct state_ctx *c, uint32_t cmd_id,
                          int32_t *outer, int32_t *inner) {
    dma_sync(&c->sb, 0);
    memset(c->sb.addr, 0, 128);
    put_le32(c->sb.addr + 0, cmd_id);
    put_le32(c->sb.addr + 12, KM_STATE_SIZE);
    dma_sync(&c->sb, 4);
    struct qseecom_send_modfd_cmd_req req;
    memset(&req, 0, sizeof(req));
    req.cmd_req_buf = (uint64_t)(uintptr_t)c->sb.addr;
    req.cmd_req_len = 16;
    req.resp_buf = (uint64_t)(uintptr_t)(c->sb.addr + KM_CMD_RESP_OFF);
    req.resp_len = 64;
    req.ifd_data[0].fd = c->st.fd;
    req.ifd_data[0].cmd_buf_offset = 4;
    if (ioctl(c->qfd, QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ, &req) != 0)
        return -errno;
    dma_sync(&c->sb, 0);
    *outer = (int32_t)le32(c->sb.addr + KM_CMD_RESP_OFF + 0);
    *inner = (int32_t)le32(c->sb.addr + KM_CMD_RESP_OFF + 8);
    return 0;
}
static int state_read(struct state_ctx *c, uint8_t out[KM_STATE_SIZE],
                      int32_t *outer, int32_t *inner) {
    memset(c->st.addr, 0, c->st.len);
    dma_sync(&c->st, 4);
    int rc = state_send_cmd(c, KM_CMD_READ_DEVICE_STATE, outer, inner);
    if (rc < 0) return rc;
    dma_sync(&c->st, 0);
    memcpy(out, c->st.addr, KM_STATE_SIZE);
    return 0;
}
static int state_write(struct state_ctx *c, const uint8_t in[KM_STATE_SIZE],
                       int32_t *outer, int32_t *inner) {
    memcpy(c->st.addr, in, KM_STATE_SIZE);
    dma_sync(&c->st, 4);
    return state_send_cmd(c, KM_CMD_WRITE_DEVICE_STATE, outer, inner);
}

static int valid_kmtb(const uint8_t *d) {
    if (memcmp(d, "ANDROID-BOOT!", 13) != 0) return 0;
    uint32_t pk = le32(d + 0x94);
    if (pk > 2048) return 0;
    if (le32(d + 0xca4) > 32) return 0;
    return 1;
}

static void print_hex(FILE *f, const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", d[i]);
}

/* ---- QSEECom app bridge (same protocol as kmq_srv) ---- */
struct QSEECom_handle;
typedef int (*fn_start)(struct QSEECom_handle **, const char *, const char *, uint32_t);
typedef int (*fn_send)(struct QSEECom_handle *, void *, uint32_t, void *, uint32_t);
typedef int (*fn_shutdown)(struct QSEECom_handle **);

static int serve_mode(uint32_t shm, int port, uint32_t rsplen) {
    const char *libpath = "/vendor/lib64/libQSEEComAPI.so";
    const char *attach = "/data/local/tmp/kmattach";
    const char *app = "keymaster64";
    void *lib = dlopen(libpath, RTLD_NOW);
    if (!lib) { printf("ERR dlopen %s\n", dlerror()); fflush(stdout); return 1; }
    fn_start start = (fn_start)dlsym(lib, "QSEECom_start_app");
    fn_send sendc = (fn_send)dlsym(lib, "QSEECom_send_cmd");
    fn_shutdown shut = (fn_shutdown)dlsym(lib, "QSEECom_shutdown_app");
    if (!start || !sendc || !shut) { printf("ERR syms\n"); fflush(stdout); return 1; }
    struct QSEECom_handle *h = NULL;
    int rc = start(&h, attach, app, shm);
    if (rc || !h) { printf("ERR start rc=%d\n", rc); fflush(stdout); return 2; }
    unsigned char *sb = *(unsigned char **)h;
    uint32_t sblen = *(uint32_t *)((char *)h + 8);
    printf("ATTACH sb=%p sblen=0x%x\n", sb, sblen);
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 3; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("bind"); return 4; }
    if (listen(srv, 1) < 0) { perror("listen"); return 5; }
    printf("LISTEN %d\n", port);
    fflush(stdout);
    int cli = accept(srv, NULL, NULL);
    if (cli < 0) { perror("accept"); return 6; }
    FILE *f = fdopen(cli, "r+");
    if (!f) { perror("fdopen"); return 7; }
    fprintf(f, "READY\n");
    fflush(f);

    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    uint32_t maxreq = (sblen > rsplen) ? sblen - rsplen : 0;
    while ((n = getline(&line, &cap, f)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' '))
            line[--n] = 0;
        if (n == 0) continue;
        if (strcmp(line, "q") == 0) break;

        if (strncmp(line, "K ", 2) == 0) {
            if (strcmp(line, "K R") == 0) {
                struct state_ctx ctx;
                int e = state_ctx_open(&ctx);
                if (e < 0) {
                    fprintf(f, "ERR KMTB open-state %d\n", -e);
                    fflush(f);
                    continue;
                }
                uint8_t out[KM_STATE_SIZE];
                int32_t outer = 0, inner = 0;
                e = state_read(&ctx, out, &outer, &inner);
                if (e < 0) {
                    fprintf(f, "ERR KMTB read-ioctl %d\n", -e);
                } else if (inner == 0 && valid_kmtb(out)) {
                    fprintf(f, "KMTB R %d %d %d ", outer, inner, KM_STATE_SIZE);
                    print_hex(f, out, KM_STATE_SIZE);
                    fprintf(f, "\n");
                } else {
                    fprintf(f, "KMTB R %d %d 0\n", outer, inner);
                }
                state_ctx_close(&ctx);
                fflush(f);
                continue;
            }
            if (strncmp(line, "K W ", 4) == 0) {
                const char *p = line + 4;
                size_t hl = strlen(p);
                if (hl != KM_STATE_SIZE * 2) {
                    fprintf(f, "ERR KMTB write-hex-len %zu\n", hl);
                    fflush(f);
                    continue;
                }
                uint8_t in[KM_STATE_SIZE];
                int bad = 0;
                for (size_t i = 0; i < KM_STATE_SIZE; i++) {
                    int x = hexval((unsigned char)p[2 * i]);
                    int y = hexval((unsigned char)p[2 * i + 1]);
                    if (x < 0 || y < 0) { bad = 1; break; }
                    in[i] = (uint8_t)((x << 4) | y);
                }
                if (bad || !valid_kmtb(in)) {
                    fprintf(f, "ERR KMTB write-invalid %s\n", bad ? "hex" : "data");
                    fflush(f);
                    continue;
                }
                struct state_ctx ctx;
                int e = state_ctx_open(&ctx);
                if (e < 0) {
                    fprintf(f, "ERR KMTB open-state %d\n", -e);
                    fflush(f);
                    continue;
                }
                int32_t wo = 0, wi = 0, ro = 0, ri = 0;
                e = state_write(&ctx, in, &wo, &wi);
                if (e < 0) {
                    fprintf(f, "ERR KMTB write-ioctl %d\n", -e);
                    state_ctx_close(&ctx);
                    fflush(f);
                    continue;
                }
                uint8_t out[KM_STATE_SIZE];
                e = state_read(&ctx, out, &ro, &ri);
                if (e < 0) {
                    fprintf(f, "ERR KMTB readback-ioctl %d\n", -e);
                } else {
                    fprintf(f, "KMTB W %d %d %d %d %d ", wo, wi, ro, ri, KM_STATE_SIZE);
                    print_hex(f, out, KM_STATE_SIZE);
                    fprintf(f, "\n");
                }
                state_ctx_close(&ctx);
                fflush(f);
                continue;
            }
            fprintf(f, "ERR KMTB bad-command\n");
            fflush(f);
            continue;
        }

        if (line[0] == 'R' && line[1] == ' ') {
            const char *p = line + 2;
            uint32_t rlen = (uint32_t)(strlen(p) / 2);
            if (rlen == 0 || rlen > 0x8000 || rlen + 0x800 > sblen) {
                fprintf(f, "ERR R bad-len 0x%x sblen=0x%x\n", rlen, sblen);
                fflush(f);
                continue;
            }
            int bad = 0;
            for (uint32_t i = 0; i < rlen; i++) {
                int x = hexval((unsigned char)p[2 * i]);
                int y = hexval((unsigned char)p[2 * i + 1]);
                if (x < 0 || y < 0) { bad = 1; break; }
                sb[i] = (unsigned char)((x << 4) | y);
            }
            if (bad) { fprintf(f, "ERR R bad-hex\n"); fflush(f); continue; }
            memset(sb + 0x8000, 0xA5, 0x800);
            errno = 0;
            int sr = sendc(h, sb, rlen, sb + 0x8000, sblen - 0x8000);
            int er = errno;
            fprintf(f, "REQ ");
            for (uint32_t i = 0; i < 0x1000 && i < sblen; i++) fprintf(f, "%02x", sb[i]);
            fprintf(f, "\nRSP %d %d %x 0 ", sr, er, rlen);
            for (uint32_t i = 0; i < 0x800 && 0x8000 + i < sblen; i++)
                fprintf(f, "%02x", sb[0x8000 + i]);
            fprintf(f, "\n");
            fflush(f);
            continue;
        }

        if (n & 1) { fprintf(f, "ERR odd\n"); fflush(f); continue; }
        uint32_t rlen = (uint32_t)(n / 2);
        uint32_t reqlen = (rlen + 63) & ~63u;
        if (reqlen > maxreq) {
            fprintf(f, "ERR too-big req=0x%x max=0x%x\n", reqlen, maxreq);
            fflush(f);
            continue;
        }
        unsigned char *req = calloc(1, reqlen);
        unsigned char *rsp = malloc(rsplen);
        int bad = 0;
        for (uint32_t i = 0; i < rlen; i++) {
            int x = hexval((unsigned char)line[2 * i]);
            int y = hexval((unsigned char)line[2 * i + 1]);
            if (x < 0 || y < 0) { bad = 1; break; }
            req[i] = (unsigned char)((x << 4) | y);
        }
        if (bad) { fprintf(f, "ERR bad-hex\n"); fflush(f); free(req); free(rsp); continue; }
        memset(sb + reqlen, 0xA5, rsplen);
        errno = 0;
        int sr = sendc(h, req, reqlen, rsp, rsplen);
        int er = errno;
        fprintf(f, "RSP %d %d %x 0 ", sr, er, reqlen);
        for (uint32_t i = 0; i < rsplen; i++) fprintf(f, "%02x", rsp[i]);
        fprintf(f, "\n");
        fflush(f);
        free(req);
        free(rsp);
    }
    free(line);
    fclose(f);
    close(srv);
    shut(&h);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2 || strcmp(argv[1], "serve") != 0) {
        fprintf(stderr, "usage: %s serve SHM PORT RSPLEN\n", argv[0]);
        return 1;
    }
    uint32_t shm = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 0x80000;
    int port = argc > 3 ? atoi(argv[3]) : 39002;
    uint32_t rsplen = argc > 4 ? (uint32_t)strtoul(argv[4], NULL, 0) : 0x4000;
    return serve_mode(shm, port, rsplen);
}
