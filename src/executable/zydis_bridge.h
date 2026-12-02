#ifndef DF_ZYDIS_BRIDGE_H
#define DF_ZYDIS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t value;
    uint8_t byte_offset;
    uint8_t bit_size;
} DfDecodedImmediate;

typedef enum {
    DF_FLOW_NEXT,
    DF_FLOW_CALL,
    DF_FLOW_RETURN,
    DF_FLOW_JUMP,
    DF_FLOW_CONDITIONAL,
    DF_FLOW_STOP,
} DfFlow;

typedef struct {
    int64_t displacement;
    uint16_t memory_width;
    uint16_t registers_written;
    uint8_t memory_base;
    uint8_t destination_register;
    uint8_t source_register;
    uint8_t move_width;
    uint8_t source_size;
    bool writes_memory;
    bool immediate_source;
    bool zero_source;
} DfEffects;

typedef struct {
    uint64_t branch_target;
    uint64_t rip_relative_address;
    DfDecodedImmediate immediates[2];
    uint8_t length;
    bool has_rip_relative_address;
    bool has_branch_target;
    DfFlow flow;
    DfEffects effects;
} DfDecodedInstruction;

/* Decodes one instruction and populates the result on success. */
bool df_decode_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                      DfDecodedInstruction *result);

#endif
