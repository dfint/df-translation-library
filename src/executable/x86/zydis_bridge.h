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

typedef enum {
    DF_OPERAND_OTHER,
    DF_OPERAND_REGISTER,
    DF_OPERAND_MEMORY,
    DF_OPERAND_IMMEDIATE,
} DfOperandKind;

typedef enum {
    DF_OPCODE_OTHER,
    DF_OPCODE_MOV,
    DF_OPCODE_LEA,
    DF_OPCODE_VECTOR_MOV,
    DF_OPCODE_XOR,
    DF_OPCODE_ADD,
    DF_OPCODE_SUB,
} DfOpcode;

enum { DF_MAX_OPERANDS = 10 };

typedef struct {
    int64_t displacement;
    uint16_t bit_size;
    uint16_t register_id;
    uint8_t register_slot;
    uint8_t vector_slot;
    uint8_t memory_base;
    uint8_t memory_index;
    uint8_t memory_scale;
    bool writes;
    bool reads;
    bool unconditional_write;
    bool high_byte;
    bool has_index;
    bool flat_segment;
    DfOperandKind kind;
} DfOperand;

typedef struct {
    uint64_t branch_target;
    uint64_t rip_relative_address;
    DfDecodedImmediate immediates[2];
    uint8_t length;
    bool has_rip_relative_address;
    bool has_branch_target;
    DfFlow flow;
    DfOpcode opcode;
    uint8_t address_width;
    uint8_t operand_count;
    uint8_t visible_operand_count;
    DfOperand operands[DF_MAX_OPERANDS];
} DfDecodedInstruction;

/* Decodes one instruction and populates the result on success. */
bool df_decode_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                      DfDecodedInstruction *result);

typedef struct {
    uint64_t branch_target;
    uint64_t rip_relative_address;
    uint8_t length;
    bool has_branch_target;
    bool has_rip_relative_address;
} DfInstructionAddresses;

/* Decodes instruction boundaries and relative destinations for linear scans. */
bool df_scan_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                    DfInstructionAddresses *result);

#endif
