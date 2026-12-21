// One M-profile vCPU. Hash control flow and guest addresses from the
// signing entry through the public report, or individual screens and solves.
// Never record operand values.
#include <qemu-plugin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
static uint64_t entry, instructions, accesses, flow = 1, addresses = 1;
static int active;
static uint64_t solve_entry, select_entry, check_entry, returns[6];
static int screens;
static uint64_t stop_pc;
static int complete;

// Virtual timer boundaries can split a block differently between boots.
// Compose the rolling instruction hash independent of block boundaries.
struct chunk {
    struct chunk *next;
    uint64_t first, count, multiplier, offset;
};
static struct chunk *chunks;

static uint64_t mix(uint64_t h, uint64_t x) {
    return (h ^ x) * UINT64_C(1099511628211);
}

static void block(unsigned cpu, void *arg) {
    const struct chunk *part = arg;
    // Optional second argument bounds a whole keygen call, including
    // the cursor and solution selection between the two rounds.
    if (stop_pc && part->first == stop_pc) {
        if (!active || complete) abort();
        active = 0;
        complete = 1;
    }
    if (active && screens) {
        for (int i = 0; i < 6; i++) {
            if (part->first != returns[i]) continue;
            fprintf(stderr, "slot %d %llu %llx %llu %llx\n", i == 5 ? 1 : i,
                    (unsigned long long)instructions, (unsigned long long)flow,
                    (unsigned long long)accesses, (unsigned long long)addresses);
            active = 0;
            break;
        }
    }
    if (part->first == entry || (screens && (part->first == solve_entry ||
            part->first == select_entry || part->first == check_entry))) {
        if (active) abort();
        instructions = accesses = 0;
        flow = addresses = 1;
        active = 1;
    }
    if (active) {
        instructions += part->count;
        flow = flow * part->multiplier + part->offset;
    }
}

static void memory(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t addr, void *arg) {
    if (active) {
        accesses++;
        addresses = mix(addresses, addr | ((uint64_t)qemu_plugin_mem_is_store(info) << 32)
                                       | ((uint64_t)qemu_plugin_mem_size_shift(info) << 33));
    }
}

static void translate(struct qemu_plugin_tb *tb, void *arg) {
    struct chunk *part = calloc(1, sizeof(*part));
    if (!part) abort();
    part->next = chunks;
    chunks = part;
    part->first = qemu_plugin_tb_vaddr(tb);
    part->count = qemu_plugin_tb_n_insns(tb);
    part->multiplier = 1;
    qemu_plugin_register_vcpu_tb_exec_cb(tb, block, QEMU_PLUGIN_CB_NO_REGS, part);
    for (size_t i = 0; i < part->count; i++) {
        uint64_t pc = qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, i));
        part->multiplier *= UINT64_C(1099511628211);
        part->offset = part->offset * UINT64_C(1099511628211) + pc;
        qemu_plugin_register_vcpu_mem_cb(qemu_plugin_tb_get_insn(tb, i), memory,
            QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
    }
}

static void report(void *arg) {
    while (chunks) {
        struct chunk *next = chunks->next;
        free(chunks);
        chunks = next;
    }
    if (stop_pc && (!complete || active)) abort();
    if (screens) {
        if (active) abort();
        return;
    }
    fprintf(stderr, "trace %llu %llx %llu %llx\n", (unsigned long long)instructions,
            (unsigned long long)flow, (unsigned long long)accesses, (unsigned long long)addresses);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                          int argc, char **argv) {
    if ((argc != 1 && argc != 2 && argc != 10) || !(entry = strtoull(argv[0], NULL, 16))) return -1;
    if (argc == 2 && !(stop_pc = strtoull(argv[1], NULL, 16))) return -1;
    screens = argc == 10;
    if (screens && !(solve_entry = strtoull(argv[1], NULL, 16))) return -1;
    if (screens && !(select_entry = strtoull(argv[2], NULL, 16))) return -1;
    if (screens && !(check_entry = strtoull(argv[3], NULL, 16))) return -1;
    // The compiler peeled the initial round. Return 5 is slot 1
    // in subsequent rounds and uses the same public stream address.
    for (int i = 4; i < argc; i++) {
        if (!(returns[i-4] = strtoull(argv[i], NULL, 16))) return -1;
    }
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_atexit_cb(id, report, NULL);
    return 0;
}
