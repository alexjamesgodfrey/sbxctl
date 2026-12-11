/* libnss_sbx: resolve intercepted domains (e.g. *.amazonaws.com) to the edge sidecar.
 *
 * Modal mounts /etc/resolv.conf read-only and the container has no CAP_NET_ADMIN, so DNS
 * can't be redirected the usual ways. /etc/nsswitch.conf is writable, so this module sits
 * between "files" and "dns". It reads /run/sbx/nss: line 1 is the edge IPv4 address, each
 * following line a domain rule. A prefix of "!" excludes matches (e.g. "!domain" excludes
 * domain and *.domain; "!.domain" excludes strict subdomains *.domain only while leaving bare
 * domain eligible), and exclusions always override inclusions. No file means UNAVAIL, so
 * lookups fall through to DNS.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <nss.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#ifndef NSS_SBX_CFG
#define NSS_SBX_CFG "/run/sbx/nss"
#endif

static int load(struct in_addr *ip, char *suf, size_t n) {
    FILE *f = fopen(NSS_SBX_CFG, "re");
    if (!f) return 0;
    char line[256];
    if (!fgets(line, sizeof line, f)) { fclose(f); return 0; }
    line[strcspn(line, "\r\n")] = 0;
    if (inet_pton(AF_INET, line, ip) != 1) { fclose(f); return 0; }
    size_t used = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        size_t l = strlen(line);
        if (!l) continue;
        if (used + l + 2 > n) break;
        memcpy(suf + used, line, l + 1);
        used += l + 1;
    }
    suf[used] = 0;
    fclose(f);
    return 1;
}

static int match_one(const char *name, size_t nl, const char *s, int strict) {
    size_t sl = strlen(s);
    while (sl && s[sl - 1] == '.') sl--;
    if (!sl) return 0;
    if (!strict && nl == sl && strncasecmp(name, s, sl) == 0) return 1;
    if (nl > sl && name[nl - sl - 1] == '.' && strncasecmp(name + nl - sl, s, sl) == 0) return 1;
    return 0;
}

static int matches(const char *name, const char *suf) {
    size_t nl = strlen(name);
    while (nl && name[nl - 1] == '.') nl--;
    if (!nl) return 0;
    int matched = 0;
    for (const char *s = suf; *s; s += strlen(s) + 1) {
        int neg = (s[0] == '!');
        const char *pat = neg ? s + 1 : s;
        int strict = (pat[0] == '.');
        if (strict) pat++;
        if (match_one(name, nl, pat, strict)) {
            if (neg) return 0;
            matched = 1;
        }
    }
    return matched;
}

static enum nss_status lookup(const char *name, struct in_addr *ip, int *errnop, int *herrnop) {
    char suf[2048];
    if (!load(ip, suf, sizeof suf)) { *errnop = ENOENT; *herrnop = NO_RECOVERY; return NSS_STATUS_UNAVAIL; }
    if (!matches(name, suf)) { *errnop = ENOENT; *herrnop = HOST_NOT_FOUND; return NSS_STATUS_NOTFOUND; }
    return NSS_STATUS_SUCCESS;
}

static char *take(char **p, size_t *left, size_t n, size_t align) {
    uintptr_t pad = (align - ((uintptr_t)*p % align)) % align;
    if (*left < pad + n) return NULL;
    char *r = *p + pad;
    *p += pad + n;
    *left -= pad + n;
    return r;
}

enum nss_status _nss_sbx_gethostbyname4_r(const char *name, struct gaih_addrtuple **pat, char *buffer,
                                          size_t buflen, int *errnop, int *herrnop, int32_t *ttlp) {
    struct in_addr ip;
    enum nss_status st = lookup(name, &ip, errnop, herrnop);
    if (st != NSS_STATUS_SUCCESS) return st;
    char *p = buffer;
    size_t left = buflen, nlen = strlen(name) + 1;
    struct gaih_addrtuple *t = *pat;
    if (!t) t = (struct gaih_addrtuple *)take(&p, &left, sizeof *t, __alignof__(struct gaih_addrtuple));
    char *nm = take(&p, &left, nlen, 1);
    if (!t || !nm) { *errnop = ERANGE; *herrnop = NETDB_INTERNAL; return NSS_STATUS_TRYAGAIN; }
    memcpy(nm, name, nlen);
    memset(t, 0, sizeof *t);
    t->name = nm;
    t->family = AF_INET;
    memcpy(t->addr, &ip, sizeof ip);
    *pat = t;
    if (ttlp) *ttlp = 30;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_sbx_gethostbyname3_r(const char *name, int af, struct hostent *result, char *buffer,
                                          size_t buflen, int *errnop, int *herrnop, int32_t *ttlp,
                                          char **canonp) {
    struct in_addr ip;
    enum nss_status st = lookup(name, &ip, errnop, herrnop);
    if (st != NSS_STATUS_SUCCESS) return st;
    if (af != AF_INET) { *errnop = EAFNOSUPPORT; *herrnop = NO_DATA; return NSS_STATUS_NOTFOUND; }
    char *p = buffer;
    size_t left = buflen, nlen = strlen(name) + 1;
    char **aliases = (char **)take(&p, &left, sizeof(char *), __alignof__(char *));
    char **addrs = (char **)take(&p, &left, 2 * sizeof(char *), __alignof__(char *));
    char *addr = take(&p, &left, sizeof ip, __alignof__(struct in_addr));
    char *nm = take(&p, &left, nlen, 1);
    if (!aliases || !addrs || !addr || !nm) { *errnop = ERANGE; *herrnop = NETDB_INTERNAL; return NSS_STATUS_TRYAGAIN; }
    memcpy(nm, name, nlen);
    memcpy(addr, &ip, sizeof ip);
    aliases[0] = NULL;
    addrs[0] = addr;
    addrs[1] = NULL;
    result->h_name = nm;
    result->h_aliases = aliases;
    result->h_addrtype = AF_INET;
    result->h_length = sizeof ip;
    result->h_addr_list = addrs;
    if (ttlp) *ttlp = 30;
    if (canonp) *canonp = nm;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_sbx_gethostbyname2_r(const char *name, int af, struct hostent *result, char *buffer,
                                          size_t buflen, int *errnop, int *herrnop) {
    return _nss_sbx_gethostbyname3_r(name, af, result, buffer, buflen, errnop, herrnop, NULL, NULL);
}

enum nss_status _nss_sbx_gethostbyname_r(const char *name, struct hostent *result, char *buffer,
                                         size_t buflen, int *errnop, int *herrnop) {
    return _nss_sbx_gethostbyname3_r(name, AF_INET, result, buffer, buflen, errnop, herrnop, NULL, NULL);
}
