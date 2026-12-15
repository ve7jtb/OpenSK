// Count Thumb instruction slots in translated blocks, including IT slots.
// This is an emulator work metric, not CPU cycles.
#include <stdint.h>
#include <unicorn/unicorn.h>

static uint64_t counts[0x40000];
static uint32_t min_sp[0x40000];
static uint16_t sizes[0x40000];
static const uint8_t *image;

// Use the same Unicorn instance as the Python binding. Sample the
// stack on translated block entry, independently of the fill pattern.
static uc_err (*read_register)(uc_engine *, int, void *);

void init(const uint8_t *text, uc_err (*reader)(uc_engine *, int, void *)) {
    read_register = reader;
    image = text;
    for (unsigned i=0; i<0x40000; i++) {
        counts[i]=0;
        sizes[i]=0;
        min_sp[i]=UINT32_MAX;
    }
}

void block(uc_engine *cpu, uint64_t pc, uint32_t size, void *opaque) {
    if (pc < 0x10000 || pc+size > 0x80000) return;
    unsigned index = pc / 2;
    uint32_t sp;
    if (read_register(cpu, UC_ARM_REG_SP, &sp) != UC_ERR_OK) {
        sp = 0;  // Fail the runner's RAM check.
    }
    if (sp < min_sp[index]) min_sp[index] = sp;
    if (!sizes[index]) {
        unsigned n=0;
        for (unsigned i=0; i<size; i+=image[pc-0x10000+i+1]>=0xe8 ? 4 : 2) n++;
        sizes[index]=n;
    }
    counts[index]+=sizes[index];
}

uint64_t total(unsigned start, unsigned end) {
    uint64_t sum=0;
    for (unsigned i=start/2; i<end/2 && i<0x40000; i++) sum+=counts[i];
    return sum;
}

uint32_t lowest_sp(unsigned start, unsigned end) {
    uint32_t low = UINT32_MAX;
    for (unsigned i=start/2; i<end/2 && i<0x40000; i++) {
        if (min_sp[i] < low) low = min_sp[i];
    }
    return low;
}
