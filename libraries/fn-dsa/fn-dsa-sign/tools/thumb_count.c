// Count Thumb instruction slots in translated blocks, including IT slots.
// This is an emulator work metric, not CPU cycles.
#include <stdint.h>
static uint64_t counts[0x40000];
static uint16_t sizes[0x40000];
static const uint8_t *image;

void init(const uint8_t *text) {
    image = text;
    for (unsigned i=0; i<0x40000; i++) {
        counts[i]=0;
        sizes[i]=0;
    }
}

void block(void *cpu, uint64_t pc, uint32_t size, void *opaque) {
    if (pc < 0x10000 || pc+size > 0x80000) return;
    unsigned index = pc / 2;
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
