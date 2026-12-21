#ifndef ZB_ZYDIS_BRIDGE_H
#define ZB_ZYDIS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t value;
    uint8_t byte_offset;
    uint8_t bit_size;
} ZbDecodedImmediate;

typedef enum {
    ZB_FLOW_NEXT,
    ZB_FLOW_CALL,
    ZB_FLOW_RETURN,
    ZB_FLOW_JUMP,
    ZB_FLOW_CONDITIONAL,
    ZB_FLOW_STOP,
} ZbFlow;

typedef enum {
    ZB_OPERAND_OTHER,
    ZB_OPERAND_REGISTER,
    ZB_OPERAND_MEMORY,
    ZB_OPERAND_IMMEDIATE,
} ZbOperandKind;

typedef enum {
    ZB_OPCODE_OTHER,
    ZB_OPCODE_MOV,
    ZB_OPCODE_LEA,
    ZB_OPCODE_VECTOR_MOV,
    ZB_OPCODE_XOR,
    ZB_OPCODE_ADD,
    ZB_OPCODE_SUB,
} ZbOpcode;

enum { ZB_MAX_OPERANDS = 10 };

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
    ZbOperandKind kind;
} ZbOperand;

typedef struct {
    uint64_t branch_target;
    uint64_t rip_relative_address;
    ZbDecodedImmediate immediates[2];
    uint8_t length;
    bool has_rip_relative_address;
    bool has_branch_target;
    ZbFlow flow;
    ZbOpcode opcode;
    uint8_t address_width;
    uint8_t operand_count;
    uint8_t visible_operand_count;
    ZbOperand operands[ZB_MAX_OPERANDS];
} ZbDecodedInstruction;

/* Decodes one instruction and populates the result on success. */
bool zb_decode_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                      ZbDecodedInstruction *result);

typedef struct {
    uint64_t branch_target;
    uint64_t rip_relative_address;
    uint8_t length;
    bool has_branch_target;
    bool has_rip_relative_address;
} ZbInstructionAddresses;

/* Decodes instruction boundaries and relative destinations for linear scans. */
bool zb_scan_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                    ZbInstructionAddresses *result);

#endif
