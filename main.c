#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *name;
    char *type;
    int ttl;
    char *rdata;
} Record;

typedef struct {
    Record *items;
    int len;
    int cap;
} Records;

typedef struct {
    char *name;
    char *type;
    int ttl;
    char *rdata;
    int cached_at;
} CacheEntry;

typedef struct {
    CacheEntry *items;
    int len;
    int cap;
} Cache;

typedef struct {
    char *zone;
    char *ns;
} NsMap;

typedef struct {
    char *server;
    char *name;
    char *type;
    char *rdata;
} ServerRecord;

static char *xstrdup(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) exit(1);
    memcpy(p, s, n + 1);
    return p;
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == 0) return s;
    char *e = s + strlen(s) - 1;
    while (e >= s && isspace((unsigned char)*e)) *e-- = 0;
    return s;
}

static int starts_with(const char *s, const char *p) {
    return strncmp(s, p, strlen(p)) == 0;
}

static int is_type(const char *s) {
    const char *types[] = {"A", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "AAAA", "SRV", NULL};
    for (int i = 0; types[i]; i++) {
        if (strcmp(s, types[i]) == 0) return 1;
    }
    return 0;
}

static int type_code(const char *s) {
    if (strcmp(s, "A") == 0) return 1;
    if (strcmp(s, "NS") == 0) return 2;
    if (strcmp(s, "CNAME") == 0) return 5;
    if (strcmp(s, "SOA") == 0) return 6;
    if (strcmp(s, "PTR") == 0) return 12;
    if (strcmp(s, "MX") == 0) return 15;
    if (strcmp(s, "TXT") == 0) return 16;
    if (strcmp(s, "AAAA") == 0) return 28;
    if (strcmp(s, "SRV") == 0) return 33;
    return 0;
}

static void records_add(Records *r, const char *name, const char *type, int ttl, const char *rdata) {
    if (r->len == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 16;
        r->items = (Record *)realloc(r->items, sizeof(Record) * r->cap);
        if (!r->items) exit(1);
    }
    r->items[r->len].name = xstrdup(name);
    r->items[r->len].type = xstrdup(type);
    r->items[r->len].ttl = ttl;
    r->items[r->len].rdata = xstrdup(rdata);
    r->len++;
}

static void cache_add(Cache *c, const Record *r, int now) {
    if (c->len == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 16;
        c->items = (CacheEntry *)realloc(c->items, sizeof(CacheEntry) * c->cap);
        if (!c->items) exit(1);
    }
    c->items[c->len].name = xstrdup(r->name);
    c->items[c->len].type = xstrdup(r->type);
    c->items[c->len].ttl = r->ttl;
    c->items[c->len].rdata = xstrdup(r->rdata);
    c->items[c->len].cached_at = now;
    c->len++;
}

static int split_ws(char *s, char **parts, int max_parts) {
    int n = 0;
    char *p = s;
    while (*p && n < max_parts) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        parts[n++] = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (*p) *p++ = 0;
    }
    return n;
}

static int split_ws_rest(char *s, char **parts, int max_parts) {
    int n = 0;
    char *p = s;
    while (*p && n < max_parts) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        parts[n++] = p;
        if (n == max_parts) break;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (*p) *p++ = 0;
    }
    if (n == max_parts) trim(parts[n - 1]);
    return n;
}

static int split_pipe(char *s, char **parts, int max_parts) {
    int n = 0;
    char *p = s;
    while (n < max_parts) {
        parts[n++] = p;
        char *bar = strchr(p, '|');
        if (!bar) break;
        *bar = 0;
        p = bar + 1;
    }
    return n;
}

static int hex_value(int c) {
    if ('0' <= c && c <= '9') return c - '0';
    if ('a' <= c && c <= 'f') return c - 'a' + 10;
    if ('A' <= c && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int from_hex(const char *hex, unsigned char *out, int max_out) {
    int len = (int)strlen(hex);
    if (len % 2) return -1;
    int n = len / 2;
    if (n > max_out) n = max_out;
    for (int i = 0; i < n; i++) {
        int hi = hex_value(hex[i * 2]);
        int lo = hex_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return len / 2;
}

static void print_hex(const unsigned char *buf, int n) {
    for (int i = 0; i < n; i++) printf("%02x", buf[i]);
    printf("\n");
}

static void put_u16(unsigned char *buf, int *n, int v) {
    buf[(*n)++] = (unsigned char)((v >> 8) & 255);
    buf[(*n)++] = (unsigned char)(v & 255);
}

static void put_u32(unsigned char *buf, int *n, uint32_t v) {
    buf[(*n)++] = (unsigned char)((v >> 24) & 255);
    buf[(*n)++] = (unsigned char)((v >> 16) & 255);
    buf[(*n)++] = (unsigned char)((v >> 8) & 255);
    buf[(*n)++] = (unsigned char)(v & 255);
}

static int encode_name(const char *domain, unsigned char *out) {
    int n = 0;
    char tmp[1024];
    strncpy(tmp, domain, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    char *d = trim(tmp);
    int len = (int)strlen(d);
    while (len > 0 && d[len - 1] == '.') d[--len] = 0;
    if (len == 0) {
        out[n++] = 0;
        return n;
    }
    char *p = d;
    while (*p) {
        char *dot = strchr(p, '.');
        int lab_len = dot ? (int)(dot - p) : (int)strlen(p);
        out[n++] = (unsigned char)lab_len;
        memcpy(out + n, p, lab_len);
        n += lab_len;
        if (!dot) break;
        p = dot + 1;
    }
    out[n++] = 0;
    return n;
}

static int decode_name_at(const unsigned char *buf, int len, int pos, char *out, int out_cap, int *next) {
    int visited[2048];
    int seen = 0;
    int out_len = 0;
    int jumped = 0;
    int steps = 0;
    *next = pos;

    while (1) {
        if (pos < 0 || pos >= len || steps++ > 255) return 0;
        for (int i = 0; i < seen; i++) {
            if (visited[i] == pos) return 0;
        }
        if (seen < (int)(sizeof(visited) / sizeof(visited[0]))) visited[seen++] = pos;
        unsigned char b = buf[pos];
        if ((b & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return 0;
            int ptr = ((b & 0x3F) << 8) | buf[pos + 1];
            if (!jumped) *next = pos + 2;
            jumped = 1;
            pos = ptr;
            continue;
        }
        if ((b & 0xC0) != 0) return 0;
        pos++;
        if (b == 0) {
            if (!jumped) *next = pos;
            out[out_len] = 0;
            return 1;
        }
        if (pos + b > len || out_len + b + 1 >= out_cap) return 0;
        if (out_len > 0) out[out_len++] = '.';
        memcpy(out + out_len, buf + pos, b);
        out_len += b;
        pos += b;
        if (!jumped) *next = pos;
    }
}

static void run_header(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        unsigned char b[512];
        int n = from_hex(lines[i], b, sizeof(b));
        if (n < 12) {
            printf("ERR\n");
            continue;
        }
        int qid = (b[0] << 8) | b[1];
        int flags = (b[2] << 8) | b[3];
        int qd = (b[4] << 8) | b[5];
        int an = (b[6] << 8) | b[7];
        int ns = (b[8] << 8) | b[9];
        int ar = (b[10] << 8) | b[11];
        printf("id=%04x qr=%d opcode=%d aa=%d tc=%d rd=%d ra=%d rcode=%d qd=%d an=%d ns=%d ar=%d\n",
               qid, (flags >> 15) & 1, (flags >> 11) & 15, (flags >> 10) & 1,
               (flags >> 9) & 1, (flags >> 8) & 1, (flags >> 7) & 1, flags & 15,
               qd, an, ns, ar);
    }
}

static void run_name(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *cmd = strtok(tmp, " ");
        char *arg = strtok(NULL, "");
        if (!cmd) continue;
        if (!arg) arg = "";
        arg = trim(arg);
        if (strcmp(cmd, "ENCODE") == 0) {
            unsigned char out[2048];
            int n = encode_name(arg, out);
            print_hex(out, n);
        } else if (strcmp(cmd, "DECODE") == 0) {
            unsigned char buf[2048];
            int n = from_hex(arg, buf, sizeof(buf));
            char name[1024];
            int next = 0;
            if (n < 0 || !decode_name_at(buf, n, 0, name, sizeof(name), &next)) printf("ERR\n");
            else printf("%s\n", name);
        }
    }
}

static void run_compressed(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *at = strchr(tmp, '@');
        if (!at) {
            printf("ERR\n");
            continue;
        }
        *at = 0;
        int off = atoi(at + 1);
        unsigned char buf[2048];
        int n = from_hex(tmp, buf, sizeof(buf));
        char name[1024];
        int next = 0;
        if (n < 0 || !decode_name_at(buf, n, off, name, sizeof(name), &next)) printf("ERR\n");
        else printf("%s next=%d\n", name, next);
    }
}

static void run_question(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *p[4];
        if (split_pipe(tmp, p, 4) != 3) continue;
        unsigned char out[4096];
        int n = 0;
        int qid = (int)strtol(p[0], NULL, 16);
        put_u16(out, &n, qid);
        put_u16(out, &n, 0x0100);
        put_u16(out, &n, 1);
        put_u16(out, &n, 0);
        put_u16(out, &n, 0);
        put_u16(out, &n, 0);
        n += encode_name(p[1], out + n);
        put_u16(out, &n, type_code(p[2]));
        put_u16(out, &n, 1);
        print_hex(out, n);
    }
}

static int parse_ipv4(const char *s, unsigned char *out) {
    int a, b, c, d;
    char tail;
    if (sscanf(s, "%d.%d.%d.%d%c", &a, &b, &c, &d, &tail) != 4) return 0;
    if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return 0;
    out[0] = (unsigned char)a;
    out[1] = (unsigned char)b;
    out[2] = (unsigned char)c;
    out[3] = (unsigned char)d;
    return 1;
}

static int parse_ipv6_side(char *s, int *groups) {
    if (*s == 0) return 0;
    int n = 0;
    char *tok = strtok(s, ":");
    while (tok) {
        if (*tok == 0 || n >= 8) return -1;
        char *end = NULL;
        long v = strtol(tok, &end, 16);
        if (*end || v < 0 || v > 0xffff) return -1;
        groups[n++] = (int)v;
        tok = strtok(NULL, ":");
    }
    return n;
}

static int parse_ipv6(const char *s, unsigned char *out) {
    int groups[8] = {0};
    char tmp[256];
    strncpy(tmp, s, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    char *dbl = strstr(tmp, "::");
    if (dbl) {
        *dbl = 0;
        char *right = dbl + 2;
        int left[8], rg[8];
        char lcopy[256], rcopy[256];
        strncpy(lcopy, tmp, sizeof(lcopy) - 1);
        lcopy[sizeof(lcopy) - 1] = 0;
        strncpy(rcopy, right, sizeof(rcopy) - 1);
        rcopy[sizeof(rcopy) - 1] = 0;
        int ln = parse_ipv6_side(lcopy, left);
        int rn = parse_ipv6_side(rcopy, rg);
        if (ln < 0 || rn < 0 || ln + rn > 8) return 0;
        for (int i = 0; i < ln; i++) groups[i] = left[i];
        for (int i = 0; i < rn; i++) groups[8 - rn + i] = rg[i];
    } else {
        int n = parse_ipv6_side(tmp, groups);
        if (n != 8) return 0;
    }
    for (int i = 0; i < 8; i++) {
        out[i * 2] = (unsigned char)((groups[i] >> 8) & 255);
        out[i * 2 + 1] = (unsigned char)(groups[i] & 255);
    }
    return 1;
}

static int build_rdata(const char *type, const char *rdata, unsigned char *out) {
    int n = 0;
    if (strcmp(type, "A") == 0) {
        parse_ipv4(rdata, out);
        return 4;
    }
    if (strcmp(type, "AAAA") == 0) {
        parse_ipv6(rdata, out);
        return 16;
    }
    if (strcmp(type, "CNAME") == 0 || strcmp(type, "NS") == 0 || strcmp(type, "PTR") == 0) {
        return encode_name(rdata, out);
    }
    if (strcmp(type, "TXT") == 0) {
        int len = (int)strlen(rdata);
        if (len > 255) len = 255;
        out[n++] = (unsigned char)len;
        memcpy(out + n, rdata, len);
        return n + len;
    }
    if (strcmp(type, "MX") == 0) {
        char tmp[1024];
        strncpy(tmp, rdata, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[2];
        if (split_ws(tmp, parts, 2) == 2) {
            put_u16(out, &n, atoi(parts[0]));
            n += encode_name(parts[1], out + n);
        }
        return n;
    }
    if (strcmp(type, "SRV") == 0) {
        char tmp[1024];
        strncpy(tmp, rdata, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[4];
        if (split_ws(tmp, parts, 4) == 4) {
            put_u16(out, &n, atoi(parts[0]));
            put_u16(out, &n, atoi(parts[1]));
            put_u16(out, &n, atoi(parts[2]));
            n += encode_name(parts[3], out + n);
        }
        return n;
    }
    if (strcmp(type, "SOA") == 0) {
        char tmp[2048];
        strncpy(tmp, rdata, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[7];
        if (split_ws(tmp, parts, 7) == 7) {
            for (char *p = parts[1]; *p; p++) {
                if (*p == '@') *p = '.';
            }
            n += encode_name(parts[0], out + n);
            n += encode_name(parts[1], out + n);
            for (int j = 2; j < 7; j++) put_u32(out, &n, (uint32_t)strtoul(parts[j], NULL, 10));
        }
        return n;
    }
    return n;
}

static void run_rr(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *p[5];
        if (split_pipe(tmp, p, 5) != 4) continue;
        unsigned char out[8192], rd[4096];
        int n = 0, rdn = build_rdata(p[1], p[3], rd);
        n += encode_name(p[0], out + n);
        put_u16(out, &n, type_code(p[1]));
        put_u16(out, &n, 1);
        put_u32(out, &n, (uint32_t)strtoul(p[2], NULL, 10));
        put_u16(out, &n, rdn);
        memcpy(out + n, rd, rdn);
        n += rdn;
        print_hex(out, n);
    }
}

static void run_rdata(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *p[10];
        int pc = split_pipe(tmp, p, 10);
        unsigned char out[4096];
        int n = 0;
        if (pc == 3 && strcmp(p[0], "MX") == 0) {
            put_u16(out, &n, atoi(p[1]));
            n += encode_name(p[2], out + n);
        } else if (pc == 5 && strcmp(p[0], "SRV") == 0) {
            put_u16(out, &n, atoi(p[1]));
            put_u16(out, &n, atoi(p[2]));
            put_u16(out, &n, atoi(p[3]));
            n += encode_name(p[4], out + n);
        } else if (pc == 8 && strcmp(p[0], "SOA") == 0) {
            for (char *q = p[2]; *q; q++) {
                if (*q == '@') *q = '.';
            }
            n += encode_name(p[1], out + n);
            n += encode_name(p[2], out + n);
            for (int j = 3; j < 8; j++) put_u32(out, &n, (uint32_t)strtoul(p[j], NULL, 10));
        }
        print_hex(out, n);
    }
}

static int name_exists(Records *zone, const char *name) {
    for (int i = 0; i < zone->len; i++) {
        if (strcmp(zone->items[i].name, name) == 0) return 1;
    }
    return 0;
}

static int find_records(Records *zone, const char *name, const char *type, Record **out, int max_out) {
    int n = 0;
    for (int i = 0; i < zone->len && n < max_out; i++) {
        if (strcmp(zone->items[i].name, name) == 0 && strcmp(zone->items[i].type, type) == 0) {
            out[n++] = &zone->items[i];
        }
    }
    return n;
}

static void print_record(const Record *r) {
    printf("%s %d IN %s %s\n", r->name, r->ttl, r->type, r->rdata);
}

static int build_cname_chain(Records *zone, const char *name, const char *type, Record **chain, int *chain_len) {
    char cur[1024];
    char visited[32][1024];
    int seen = 0;
    strncpy(cur, name, sizeof(cur) - 1);
    cur[sizeof(cur) - 1] = 0;
    *chain_len = 0;
    for (int depth = 0; depth <= 16; depth++) {
        for (int i = 0; i < seen; i++) {
            if (strcmp(visited[i], cur) == 0) return -1;
        }
        strncpy(visited[seen++], cur, sizeof(visited[0]) - 1);
        Record *matches[128];
        int mn = find_records(zone, cur, type, matches, 128);
        if (mn > 0) {
            for (int i = 0; i < mn; i++) chain[(*chain_len)++] = matches[i];
            return 1;
        }
        if (strcmp(type, "CNAME") == 0) return 0;
        Record *cn[8];
        int cn_n = find_records(zone, cur, "CNAME", cn, 8);
        if (cn_n == 0) return 0;
        chain[(*chain_len)++] = cn[0];
        strncpy(cur, cn[0]->rdata, sizeof(cur) - 1);
        cur[sizeof(cur) - 1] = 0;
    }
    return -1;
}

static void run_zone(char **lines, int count) {
    Records zone = {0};
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[5];
        int n = split_ws_rest(tmp, parts, 5);
        if (n == 0) continue;
        if (strcmp(parts[0], "RECORD") == 0 && n == 5) {
            records_add(&zone, parts[1], parts[2], atoi(parts[3]), parts[4]);
            printf("OK\n");
        } else if (strcmp(parts[0], "LOOKUP") == 0 && n >= 3) {
            Record *matches[128];
            int mn = find_records(&zone, parts[1], parts[2], matches, 128);
            if (mn > 0) {
                for (int k = 0; k < mn; k++) print_record(matches[k]);
                continue;
            }
            Record *chain[128];
            int cn = 0;
            int ok = build_cname_chain(&zone, parts[1], parts[2], chain, &cn);
            if (ok < 0) printf("LOOP DETECTED\n");
            else if (cn > 0) {
                for (int k = 0; k < cn; k++) print_record(chain[k]);
            } else if (name_exists(&zone, parts[1])) printf("NODATA\n");
            else printf("NXDOMAIN\n");
        }
    }
}

static void run_caching(char **lines, int count) {
    int now = 0;
    Cache cache = {0};
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[5];
        int n = split_ws_rest(tmp, parts, 5);
        if (n == 0) continue;
        if (strcmp(parts[0], "NOW") == 0) {
            now = atoi(parts[1]);
            printf("OK\n");
        } else if (strcmp(parts[0], "STORE") == 0 && n == 5) {
            Record r = {parts[1], parts[2], atoi(parts[3]), parts[4]};
            cache_add(&cache, &r, now);
            printf("OK\n");
        } else if (strcmp(parts[0], "GET") == 0 && n >= 3) {
            int found = 0;
            for (int j = 0; j < cache.len; j++) {
                CacheEntry *e = &cache.items[j];
                int age = now - e->cached_at;
                if (strcmp(e->name, parts[1]) == 0 && strcmp(e->type, parts[2]) == 0 && age <= e->ttl) {
                    printf("%s %d IN %s %s\n", e->name, e->ttl - age, e->type, e->rdata);
                    found = 1;
                }
            }
            if (!found) printf("MISS\n");
        }
    }
}

static int cache_lookup(Cache *cache, const char *name, const char *type, int now, Record **out, int max_out) {
    int n = 0;
    static Record tmp[1024];
    static int slot = 0;
    if (slot + max_out >= (int)(sizeof(tmp) / sizeof(tmp[0]))) slot = 0;
    for (int i = 0; i < cache->len && n < max_out; i++) {
        CacheEntry *e = &cache->items[i];
        int age = now - e->cached_at;
        if (strcmp(e->name, name) == 0 && strcmp(e->type, type) == 0 && age <= e->ttl) {
            int idx = slot++;
            tmp[idx].name = e->name;
            tmp[idx].type = e->type;
            tmp[idx].ttl = e->ttl;
            tmp[idx].rdata = e->rdata;
            out[n] = &tmp[idx];
            n++;
        }
    }
    return n;
}

static int build_cache_chain(Cache *cache, const char *name, const char *type, int now, Record **chain, int *chain_len) {
    char cur[1024];
    char visited[32][1024];
    int seen = 0;
    strncpy(cur, name, sizeof(cur) - 1);
    cur[sizeof(cur) - 1] = 0;
    *chain_len = 0;
    for (int depth = 0; depth <= 16; depth++) {
        for (int i = 0; i < seen; i++) {
            if (strcmp(visited[i], cur) == 0) return -1;
        }
        strncpy(visited[seen++], cur, sizeof(visited[0]) - 1);
        Record *matches[128];
        int mn = cache_lookup(cache, cur, type, now, matches, 128);
        if (mn > 0) {
            for (int i = 0; i < mn; i++) chain[(*chain_len)++] = matches[i];
            return 1;
        }
        if (strcmp(type, "CNAME") == 0) return 0;
        Record *cn[8];
        int cn_n = cache_lookup(cache, cur, "CNAME", now, cn, 8);
        if (cn_n == 0) return 0;
        chain[(*chain_len)++] = cn[0];
        strncpy(cur, cn[0]->rdata, sizeof(cur) - 1);
        cur[sizeof(cur) - 1] = 0;
    }
    return -1;
}

static void run_full(char **lines, int count) {
    int now = 0, hits = 0, misses = 0;
    Records auth = {0};
    Cache cache = {0};
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[5];
        int n = split_ws_rest(tmp, parts, 5);
        if (n == 0) continue;
        if (strcmp(parts[0], "NOW") == 0) {
            now = atoi(parts[1]);
            printf("OK\n");
        } else if (strcmp(parts[0], "RECORD") == 0 && n == 5) {
            records_add(&auth, parts[1], parts[2], atoi(parts[3]), parts[4]);
            printf("OK\n");
        } else if (strcmp(parts[0], "QUERY") == 0 && n >= 3) {
            Record *chain[128];
            int cn = 0;
            int cached = build_cache_chain(&cache, parts[1], parts[2], now, chain, &cn);
            if (cached > 0) {
                hits++;
                printf("HIT\n");
                for (int k = 0; k < cn; k++) print_record(chain[k]);
                continue;
            }
            misses++;
            printf("MISS\n");
            cn = 0;
            int ok = build_cname_chain(&auth, parts[1], parts[2], chain, &cn);
            if (ok < 0) {
                printf("LOOP DETECTED\n");
            } else {
                for (int k = 0; k < cn; k++) {
                    print_record(chain[k]);
                    cache_add(&cache, chain[k], now);
                }
            }
        } else if (strcmp(parts[0], "STATS") == 0) {
            printf("cache_hits=%d cache_misses=%d\n", hits, misses);
        }
    }
}

static void run_edns(char **lines, int count) {
    int edns_size = -1;
    int resp_size = 0;
    for (int i = 0; i < count; i++) {
        char tmp[256];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[2];
        int n = split_ws(tmp, parts, 2);
        if (n == 0) continue;
        if (strcmp(parts[0], "EDNS") == 0) {
            edns_size = atoi(parts[1]);
            printf("OK\n");
        } else if (strcmp(parts[0], "RESPONSE") == 0) {
            resp_size = atoi(parts[1]);
            printf("OK\n");
        } else if (strcmp(parts[0], "DECIDE") == 0) {
            int limit = edns_size < 0 ? 512 : edns_size;
            if (resp_size > limit) printf("TRUNCATE retry-tcp size=%d\n", resp_size);
            else printf("OK size=%d\n", resp_size);
            resp_size = 0;
        }
    }
}

static int suffix_match(const char *name, const char *zone) {
    if (strcmp(zone, ".") == 0) return 1;
    int nl = (int)strlen(name);
    int zl = (int)strlen(zone);
    if (nl < zl) return 0;
    if (strcmp(name + nl - zl, zone) != 0) return 0;
    return nl == zl || name[nl - zl - 1] == '.';
}

static void run_recursion(char **lines, int count) {
    NsMap ns_map[512];
    int ns_count = 0;
    ServerRecord db[1024];
    int db_count = 0;
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[5];
        int n = split_ws_rest(tmp, parts, 5);
        if (n == 0) continue;
        if (strcmp(parts[0], "NS") == 0 && n >= 3) {
            ns_map[ns_count].zone = xstrdup(parts[1]);
            ns_map[ns_count].ns = xstrdup(parts[2]);
            ns_count++;
            printf("OK\n");
        } else if (strcmp(parts[0], "RECORD") == 0 && n == 5) {
            db[db_count].server = xstrdup(parts[1]);
            db[db_count].name = xstrdup(parts[2]);
            db[db_count].type = xstrdup(parts[3]);
            db[db_count].rdata = xstrdup(parts[4]);
            db_count++;
            printf("OK\n");
        } else if (strcmp(parts[0], "RESOLVE") == 0 && n >= 3) {
            char current_ns[1024] = ".";
            char visited[64][1024];
            int seen = 0, found = 0;
            for (int j = 0; j < ns_count; j++) {
                if (strcmp(ns_map[j].zone, ".") == 0) {
                    strncpy(current_ns, ns_map[j].ns, sizeof(current_ns) - 1);
                    current_ns[sizeof(current_ns) - 1] = 0;
                    break;
                }
            }
            for (int step = 0; step < 32; step++) {
                printf("ASK %s for %s %s\n", current_ns, parts[1], parts[2]);
                for (int j = 0; j < db_count; j++) {
                    if (strcmp(db[j].server, current_ns) == 0 && strcmp(db[j].name, parts[1]) == 0 && strcmp(db[j].type, parts[2]) == 0) {
                        printf("RESULT %s IN %s %s\n", parts[1], parts[2], db[j].rdata);
                        found = 1;
                        break;
                    }
                }
                if (found) break;
                int best = -1, best_len = -1;
                for (int j = 0; j < db_count; j++) {
                    int zl = (int)strlen(db[j].name);
                    if (strcmp(db[j].server, current_ns) == 0 && strcmp(db[j].type, "NS") == 0 &&
                        suffix_match(parts[1], db[j].name) && zl > best_len) {
                        best = j;
                        best_len = zl;
                    }
                }
                if (best < 0) {
                    int map_best = -1, map_best_len = -1;
                    for (int j = 0; j < ns_count; j++) {
                        int zl = (int)strlen(ns_map[j].zone);
                        if (suffix_match(parts[1], ns_map[j].zone) && zl > map_best_len &&
                            strcmp(ns_map[j].ns, current_ns) != 0) {
                            map_best = j;
                            map_best_len = zl;
                        }
                    }
                    if (map_best < 0) break;
                    int loop = 0;
                    for (int j = 0; j < seen; j++) {
                        if (strcmp(visited[j], ns_map[map_best].ns) == 0) loop = 1;
                    }
                    if (loop) break;
                    strncpy(visited[seen++], current_ns, sizeof(visited[0]) - 1);
                    strncpy(current_ns, ns_map[map_best].ns, sizeof(current_ns) - 1);
                    current_ns[sizeof(current_ns) - 1] = 0;
                    continue;
                }
                int loop = 0;
                for (int j = 0; j < seen; j++) {
                    if (strcmp(visited[j], db[best].rdata) == 0) loop = 1;
                }
                if (loop) break;
                strncpy(visited[seen++], current_ns, sizeof(visited[0]) - 1);
                strncpy(current_ns, db[best].rdata, sizeof(current_ns) - 1);
                current_ns[sizeof(current_ns) - 1] = 0;
            }
            if (!found) printf("NXDOMAIN\n");
        }
    }
}

typedef struct {
    char *zone;
    int minimum;
} SoaMin;

typedef struct {
    char *name;
    char *type;
    char *kind;
    int cached_at;
    int ttl;
} NegEntry;

static void run_negative(char **lines, int count) {
    int now = 0;
    SoaMin soa[512];
    int soa_count = 0;
    NegEntry neg[1024];
    int neg_count = 0;
    for (int i = 0; i < count; i++) {
        char tmp[4096];
        strncpy(tmp, lines[i], sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        char *parts[5];
        int n = split_ws(tmp, parts, 5);
        if (n == 0) continue;
        if (strcmp(parts[0], "NOW") == 0) {
            now = atoi(parts[1]);
            printf("OK\n");
        } else if (strcmp(parts[0], "SOA") == 0 && n >= 3) {
            soa[soa_count].zone = xstrdup(parts[1]);
            soa[soa_count].minimum = atoi(parts[2]);
            soa_count++;
            printf("OK\n");
        } else if (strcmp(parts[0], "NEG") == 0 && n >= 4) {
            int best = -1, best_len = -1;
            for (int j = 0; j < soa_count; j++) {
                int zl = (int)strlen(soa[j].zone);
                if (suffix_match(parts[1], soa[j].zone) && zl > best_len) {
                    best = j;
                    best_len = zl;
                }
            }
            int ttl = best >= 0 ? soa[best].minimum : 0;
            neg[neg_count].name = xstrdup(parts[1]);
            neg[neg_count].type = xstrdup(parts[2]);
            neg[neg_count].kind = xstrdup(parts[3]);
            neg[neg_count].cached_at = now;
            neg[neg_count].ttl = ttl;
            neg_count++;
            printf("OK ttl=%d\n", ttl);
        } else if (strcmp(parts[0], "QUERY") == 0 && n >= 3) {
            int idx = -1;
            for (int j = neg_count - 1; j >= 0; j--) {
                if (strcmp(neg[j].name, parts[1]) == 0 && strcmp(neg[j].type, parts[2]) == 0) {
                    idx = j;
                    break;
                }
            }
            if (idx < 0) {
                printf("MISS\n");
            } else {
                int age = now - neg[idx].cached_at;
                if (age > neg[idx].ttl) printf("EXPIRED\n");
                else printf("CACHED %s ttl=%d\n", neg[idx].kind, neg[idx].ttl - age);
            }
        }
    }
}

static int looks_hex4(const char *s) {
    if (strlen(s) != 4) return 0;
    for (int i = 0; i < 4; i++) {
        if (hex_value(s[i]) < 0) return 0;
    }
    return 1;
}

static int detect_mode(char **lines, int count) {
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "EDNS ") || starts_with(lines[i], "RESPONSE ") || strcmp(lines[i], "DECIDE") == 0) return 11;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "STORE ") || starts_with(lines[i], "GET ")) return 10;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "NEG ") || starts_with(lines[i], "SOA ")) return 13;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "QUERY ") || strcmp(lines[i], "STATS") == 0) return 12;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "NS ") || starts_with(lines[i], "RESOLVE ")) return 9;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "RECORD ") || starts_with(lines[i], "LOOKUP ")) return 6;
    }
    for (int i = 0; i < count; i++) {
        if (starts_with(lines[i], "ENCODE ") || starts_with(lines[i], "DECODE ")) return 2;
    }
    for (int i = 0; i < count; i++) {
        if (strchr(lines[i], '|')) {
            char tmp[4096];
            strncpy(tmp, lines[i], sizeof(tmp) - 1);
            tmp[sizeof(tmp) - 1] = 0;
            char *p[10];
            int pc = split_pipe(tmp, p, 10);
            if (pc == 3 && looks_hex4(p[0]) && is_type(p[2])) return 3;
            if (pc == 4 && is_type(p[1])) return 5;
            return 8;
        }
    }
    for (int i = 0; i < count; i++) {
        if (strchr(lines[i], '@')) return 4;
    }
    return 1;
}

int main(void) {
    char **lines = NULL;
    int count = 0, cap = 0;
    char buf[8192];
    while (fgets(buf, sizeof(buf), stdin)) {
        char *t = trim(buf);
        if (*t == 0) continue;
        if (count == cap) {
            cap = cap ? cap * 2 : 64;
            lines = (char **)realloc(lines, sizeof(char *) * cap);
            if (!lines) return 1;
        }
        lines[count++] = xstrdup(t);
    }
    if (count == 0) return 0;
    int mode = detect_mode(lines, count);
    if (mode == 1) run_header(lines, count);
    else if (mode == 2) run_name(lines, count);
    else if (mode == 3) run_question(lines, count);
    else if (mode == 4) run_compressed(lines, count);
    else if (mode == 5) run_rr(lines, count);
    else if (mode == 6) run_zone(lines, count);
    else if (mode == 8) run_rdata(lines, count);
    else if (mode == 9) run_recursion(lines, count);
    else if (mode == 10) run_caching(lines, count);
    else if (mode == 11) run_edns(lines, count);
    else if (mode == 12) run_full(lines, count);
    else if (mode == 13) run_negative(lines, count);
    return 0;
}
