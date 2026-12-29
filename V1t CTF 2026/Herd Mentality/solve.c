/*
 * solve_continue_v3.c - safer static continuation driver for Herd Mentality.
 *
 * This version fixes the early-waterline bug in the previous scaffold:
 *   - after KING 1, Orchestrator only does the special first-crown reseed;
 *   - it does NOT advance current crown until KING 2 has been crowned.
 *
 * It also supports broader model search knobs because the real binary's later
 * shards mix the pond seed and Herd PIDs. It still never executes the PE files.
 *
 * Build:
 *   gcc -O2 -fwrapv -Wall -Wextra solve_continue_v3.c -o solve_continue_v3
 *
 * Run quick:
 *   ./solve_continue_v3
 *
 * Run wider:
 *   MAX_TICK=300 MAX_EVENT_CAND=100 MAX_STAGE_CAND=100 WEAK_PRINTABLE=1 ./solve_continue_v3
 */
#include "herd_core_v5.c"
#include <ctype.h>

typedef struct { int type, status, count; } Rule;
static Rule rules[6][2] = {
    {{0,0,0},{0,0,0}},
    {{1,2,1},{0,0,0}},
    {{2,3,2},{0,0,0}},
    {{3,5,1},{0,0,0}},
    {{2,4,1},{1,3,1}},
    {{3,2,1},{1,5,1}},
};
static int nrules[6] = {0,1,1,1,2,2};
static int expected_len[6] = {4,7,5,6,6,10};

static int max_tick = 80;
static int max_event_cand = 100;
static int max_stage_cand = 100;
static int weak_printable = 0;
static int trace_bad = 0;

static uint8_t solution_snaps[7][0x2000];
static char solution[128];

static unsigned get_env_u32(const char *name, unsigned defv) {
    const char *s = getenv(name);
    if (!s || !*s) return defv;
    return (unsigned)strtoul(s, NULL, 0);
}

static int ok_mid_char(uint8_t c) {
    if (weak_printable) return c >= 32 && c < 127 && c != '{' && c != '}';
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}
static int ok_last_char(uint8_t c, int last) {
    if (last) return c == '}';
    return ok_mid_char(c);
}

static int shard_ok(int crown) {
    int len = mem[40*crown + 68];
    if (len != expected_len[crown]) return 0;
    if (crown == 0) return memcmp(mem + 72, "v1t{", 4) == 0;
    for (int i = 0; i < len; i++) {
        if (crown == 5) {
            if (!ok_last_char(mem[40*crown + 72 + i], i == len-1)) return 0;
        } else {
            if (!ok_mid_char(mem[40*crown + 72 + i])) return 0;
        }
    }
    return 1;
}

static void shard_to(char *out, int crown) {
    int len = mem[40*crown + 68];
    if (len < 0 || len > 16) len = 0;
    memcpy(out, mem + 40*crown + 72, len);
    out[len] = 0;
}

static void dump_state_line(int crown, const char *tag) {
    char sh[32]; shard_to(sh, crown);
    printf("[%s] KING %d len=%u seal=%04x shard=%s sel=[%u,%u,%u,%u,%u,%u] tick=%u events=%u cur=%u next=%u mask=%02x\n",
           tag, crown+1, mem[40*crown+68], gw(40*crown+70), sh,
           mem[54],mem[55],mem[56],mem[57],mem[58],mem[59],gd(16),gd(20),gd(28),gd(32),gd(36));
}

static int stage_bit(int crown, int status, int slot, uint8_t *p) {
    int v8 = -1;
    if (status >= 2) {
        uint32_t expr = *(uint32_t*)(p+12) ^ (uint32_t)(73244475u * (uint32_t)slot) ^
                        (uint32_t)(668265261u * (uint32_t)crown) ^
                        (uint32_t)(374761393u * (uint32_t)status);
        uint32_t v7 = part(expr);
        v8 = (((uint8_t)(-117 * v7)) ^ ((uint8_t)(((uint32_t)(-2073254261u * v7)) >> 16))) & 1;
    }
    if (!crown && status != 1) {
        uint32_t expr = gd(8) ^ (uint32_t)slot;
        uint32_t v9 = part(expr);
        v8 = (((uint8_t)(-117 * v9)) ^ ((uint8_t)(((uint32_t)(-2073254261u * v9)) >> 16))) & 1;
    }
    return v8;
}

static int collect_slots_with_status(int want_status, int *out, int cap) {
    int n = 0;
    for (int s = 0; s < 100; s++) {
        if (!gd(568 + 24*s)) continue;
        if (mem[568 + 24*s + 18] & 4) continue;
        int st = sub_140001390((unsigned)s);
        if (st == want_status) {
            if (n < cap) out[n] = s;
            n++;
        }
    }
    return n < cap ? n : cap;
}

static void apply_event_sequence(const int *slots, const int *types, int n, uint32_t base_tick) {
    sd(16, base_tick);
    update_all_duck_hashes();
    for (int i = 0; i < n; i++) add_event(slots[i], types[i]);
}

static int try_stage_pairs(int crown, uint8_t *progress, uint8_t *event_snap) {
    int cand0[100], cand1[100], n0 = 0, n1 = 0;
    memcpy(mem, event_snap, 0x2000);
    update_all_duck_hashes();
    for (int s = 0; s < 100; s++) {
        if (!gd(568 + 24*s)) continue;
        if (mem[568 + 24*s + 18] & 4) continue;
        int st = sub_140001390((unsigned)s);
        int b = stage_bit(crown, st, s, progress);
        if (b == 0 && n0 < max_stage_cand) cand0[n0++] = s;
        if (b == 1 && n1 < max_stage_cand) cand1[n1++] = s;
    }
    if (!n0 || !n1) return 0;

    for (int i = 0; i < n0; i++) {
        for (int j = 0; j < n1; j++) {
            memcpy(mem, event_snap, 0x2000);
            dword_140025A74 = cand0[i];
            sub_1400022F0(crown, (unsigned char)sub_140001390((unsigned)cand0[i]), (long long)(uintptr_t)progress);
            dword_140025A74 = cand1[j];
            sub_1400022F0(crown, (unsigned char)sub_140001390((unsigned)cand1[j]), (long long)(uintptr_t)progress);
            if (shard_ok(crown)) {
                printf("    stage slots: half0=%d half1=%d\n", cand0[i], cand1[j]);
                dump_state_line(crown, "HIT");
                return 1;
            }
        }
    }
    return 0;
}

static void dump_status_counts(void) {
    int cnt[6] = {0};
    for (int s = 0; s < 100; s++) {
        int st = sub_140001390((unsigned)s);
        if (st >= 0 && st < 6) cnt[st]++;
    }
    printf("    status counts: st0=%d st1=%d st2=%d st3=%d st4=%d st5=%d\n", cnt[0],cnt[1],cnt[2],cnt[3],cnt[4],cnt[5]);
}

static int solve_crown0(void) {
    uint8_t p[56];
    memset(p, 0, sizeof(p));
    sub_140001680(0, (long long)(uintptr_t)p);
    for (int pass = 0; pass < 3 && !(gd(36) & 1u); pass++) {
        for (int s = 0; s < 100; s++) {
            if (!gd(568 + 24*s)) continue;
            dword_140025A74 = s;
            sub_1400022F0(0, (unsigned char)sub_140001390((unsigned)s), (long long)(uintptr_t)p);
        }
    }
    if (!shard_ok(0)) return 0;
    dump_state_line(0, "OK");

    /* IMPORTANT: no advance(0) here. Real Orchestrator only reseeds first. */
    special0();
    memcpy(solution_snaps[1], mem, 0x2000);
    memcpy(solution, "v1t{", 4); solution[4] = 0;
    return 1;
}

static int expand_rule_events(int crown, int idx, int *slots, int *types, int *nslots, uint32_t tick_base) {
    if (idx == nrules[crown]) {
        uint8_t p[56];
        uint8_t event_snap[0x2000];
        memcpy(mem, solution_snaps[crown], 0x2000);
        apply_event_sequence(slots, types, *nslots, tick_base);
        memset(p, 0, sizeof(p));
        sub_140001680(crown, (long long)(uintptr_t)p);
        if (!p[11]) return 0;
        memcpy(event_snap, mem, 0x2000);
        if (try_stage_pairs(crown, p, event_snap)) {
            char sh[32]; shard_to(sh, crown);
            strcat(solution, sh);
            if (crown < 5) {
                /* Completing KING(crown+1) advances from previous crown. */
                advance(crown);
                memcpy(solution_snaps[crown+1], mem, 0x2000);
            }
            return 1;
        }
        return 0;
    }

    Rule r = rules[crown][idx];
    int cands[100];
    int nc = collect_slots_with_status(r.status, cands, max_event_cand);
    if (nc <= 0) return 0;

    if (r.count == 1) {
        for (int a = 0; a < nc; a++) {
            int s = cands[a];
            int duplicate = 0;
            for (int k = 0; k < *nslots; k++) if (slots[k] == s) duplicate = 1;
            if (duplicate) continue;
            slots[*nslots] = s; types[*nslots] = r.type; (*nslots)++;
            if (expand_rule_events(crown, idx+1, slots, types, nslots, tick_base)) return 1;
            (*nslots)--;
        }
    } else if (r.count == 2) {
        for (int a = 0; a < nc; a++) for (int b = a+1; b < nc; b++) {
            int s0 = cands[a], s1 = cands[b];
            int dup = 0;
            for (int k = 0; k < *nslots; k++) if (slots[k] == s0 || slots[k] == s1) dup = 1;
            if (dup) continue;
            slots[*nslots] = s0; types[*nslots] = r.type; (*nslots)++;
            slots[*nslots] = s1; types[*nslots] = r.type; (*nslots)++;
            if (expand_rule_events(crown, idx+1, slots, types, nslots, tick_base)) return 1;
            (*nslots) -= 2;
        }
    }
    return 0;
}

static int solve_crown(int crown) {
    printf("[*] searching KING %d ...\n", crown+1);
    memcpy(mem, solution_snaps[crown], 0x2000);
    dump_status_counts();
    for (uint32_t tick = 0; tick < (uint32_t)max_tick; tick++) {
        int slots[8], types[8], n = 0;
        memcpy(mem, solution_snaps[crown], 0x2000);
        if (expand_rule_events(crown, 0, slots, types, &n, tick)) return 1;
        if ((tick % 100) == 99) fprintf(stderr, "    KING %d tick %u/%d\n", crown+1, tick+1, max_tick);
    }
    if (trace_bad) {
        puts("[diag] no strict hit. Try WEAK_PRINTABLE=1 first; if still none, the model needs real PID/slot timing.");
    }
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    max_tick = (int)get_env_u32("MAX_TICK", max_tick);
    max_event_cand = (int)get_env_u32("MAX_EVENT_CAND", max_event_cand);
    max_stage_cand = (int)get_env_u32("MAX_STAGE_CAND", max_stage_cand);
    weak_printable = (int)get_env_u32("WEAK_PRINTABLE", 0);
    trace_bad = (int)get_env_u32("TRACE_BAD", 0);
    uint32_t seed = get_env_u32("SEED", 0x12345678u);

    printf("[*] seed=0x%08x max_tick=%d event_cand=%d stage_cand=%d weak=%d\n",
           seed, max_tick, max_event_cand, max_stage_cand, weak_printable);
    init(seed);
    memcpy(solution_snaps[0], mem, 0x2000);
    if (!solve_crown0()) {
        puts("[-] KING 1 failed; core port is broken.");
        return 1;
    }
    for (int c = 1; c < 6; c++) {
        if (!solve_crown(c)) {
            printf("[-] no hit for KING %d with this static model.\n", c+1);
            printf("[partial] %s\n", solution);
            return 2;
        }
        printf("[partial] %s\n", solution);
    }
    printf("[FLAG] %s\n", solution);
    return 0;
}
