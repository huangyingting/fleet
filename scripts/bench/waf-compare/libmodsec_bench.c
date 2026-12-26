/*
 * One engine of the WAF head-to-head: libmodsecurity v3 through its C API,
 * the same lifecycle as crates/wafi-modsec/examples/waf_compare.rs
 * (connection, URI, headers, phases 1-2, logging), the same output.
 *
 *   cc -O2 -o libmodsec_bench libmodsec_bench.c $(pkg-config --cflags --libs modsecurity)
 *   ./libmodsec_bench <conf> <fixtures.tsv> <reps>
 *
 * Fixtures come as TSV (run.sh converts the JSON): name, method, uri,
 * headers as name: value joined by \x1f, body with \n and \r escaped.
 */
#include <modsecurity/intervention.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/transaction.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_FIXTURES 64
#define MAX_HEADERS 32

struct fixture {
    char *name, *method, *uri, *body;
    size_t body_len;
    int header_count;
    char *header_names[MAX_HEADERS], *header_values[MAX_HEADERS];
};

static char *unescape(char *s, size_t *len) {
    char *out = s, *in = s;
    while (*in) {
        if (in[0] == '\\' && in[1] == 'n') { *out++ = '\n'; in += 2; }
        else if (in[0] == '\\' && in[1] == 'r') { *out++ = '\r'; in += 2; }
        else if (in[0] == '\\' && in[1] == 't') { *out++ = '\t'; in += 2; }
        else if (in[0] == '\\' && in[1] == '\\') { *out++ = '\\'; in += 2; }
        else *out++ = *in++;
    }
    *out = 0;
    *len = (size_t)(out - s);
    return s;
}

static int load(const char *path, struct fixture *f) {
    FILE *file = fopen(path, "r");
    if (!file) { perror(path); exit(2); }
    static char line[1 << 16];
    int n = 0;
    while (n < MAX_FIXTURES && fgets(line, sizeof line, file)) {
        line[strcspn(line, "\n")] = 0;
        char *fields[5] = {0};
        char *p = line;
        for (int i = 0; i < 5; i++) { fields[i] = p; p = strchr(p, '\t'); if (!p) break; *p++ = 0; }
        if (!fields[4]) continue;
        struct fixture *x = &f[n++];
        x->name = strdup(fields[0]); x->method = strdup(fields[1]); x->uri = strdup(fields[2]);
        x->body = unescape(strdup(fields[4]), &x->body_len);
        x->header_count = 0;
        char *h = strdup(fields[3]);
        while (h && *h && x->header_count < MAX_HEADERS) {
            char *next = strchr(h, '\x1f');
            if (next) *next++ = 0;
            char *colon = strstr(h, ": ");
            if (colon) {
                *colon = 0;
                x->header_names[x->header_count] = h;
                x->header_values[x->header_count++] = colon + 2;
            }
            h = next;
        }
    }
    fclose(file);
    return n;
}

static int request(ModSecurity *msc, RulesSet *rules, struct fixture *f) {
    Transaction *tx = msc_new_transaction(msc, rules, NULL);
    msc_process_connection(tx, "127.0.0.1", 40000, "127.0.0.1", 443);
    msc_process_uri(tx, f->uri, f->method, "1.1");
    for (int i = 0; i < f->header_count; i++)
        msc_add_request_header(tx, (const unsigned char *)f->header_names[i],
                               (const unsigned char *)f->header_values[i]);
    char length[32];
    if (f->body_len) {
        snprintf(length, sizeof length, "%zu", f->body_len);
        msc_add_request_header(tx, (const unsigned char *)"Content-Length", (const unsigned char *)length);
    }
    msc_process_request_headers(tx);
    if (f->body_len) msc_append_request_body(tx, (const unsigned char *)f->body, f->body_len);
    msc_process_request_body(tx);
    ModSecurityIntervention it = {200, 0, NULL, NULL, 0};
    int status = msc_intervention(tx, &it) ? it.status : 0;
    free(it.url); free(it.log);
    msc_process_logging(tx);
    msc_transaction_cleanup(tx);
    return status;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s <conf> <fixtures.tsv> <reps>\n", argv[0]); return 2; }
    long reps = atol(argv[3]);
    ModSecurity *msc = msc_init();
    RulesSet *rules = msc_create_rules_set();
    const char *error = NULL;
    if (msc_rules_add_file(rules, argv[1], &error) < 0) { fprintf(stderr, "rules: %s\n", error); return 1; }
    static struct fixture f[MAX_FIXTURES];
    int n = load(argv[2], f);
    for (int i = 0; i < n; i++) printf("check %s %d\n", f[i].name, request(msc, rules, &f[i]));
    for (int i = 0; i < n; i++) {
        for (long r = 0; r < reps / 10 + 10; r++) request(msc, rules, &f[i]);
        double start = now();
        for (long r = 0; r < reps; r++) request(msc, rules, &f[i]);
        printf("time %s %.2f\n", f[i].name, (now() - start) / (double)reps);
    }
    msc_rules_cleanup(rules);
    msc_cleanup(msc);
    return 0;
}
