#include "zydis_bridge.h"
#include <Zydis/Zydis.h>

/* Maps x86 register aliases to a one-based general-purpose register slot. */
static uint8_t register_slot(ZydisRegister reg)
{
    reg = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
    return reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15 ? reg - ZYDIS_REGISTER_RAX + 1 : 0;
}

_Static_assert(ZB_MAX_OPERANDS >= ZYDIS_MAX_OPERAND_COUNT, "bridge operand array is too small");

/* Copies operand metadata without inferring the instruction's effects. */
static ZbOperand copy_operand(const ZydisDecodedOperand *operand)
{
    ZbOperand result = {
        .bit_size = operand->size,
        .writes = (operand->actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0,
        .reads = (operand->actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0,
        .unconditional_write = (operand->actions & ZYDIS_OPERAND_ACTION_WRITE) != 0,
    };
    switch (operand->type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:
        result.kind = ZB_OPERAND_REGISTER;
        result.register_id = operand->reg.value;
        result.register_slot = register_slot(operand->reg.value);
        switch (ZydisRegisterGetClass(operand->reg.value)) {
        case ZYDIS_REGCLASS_XMM:
        case ZYDIS_REGCLASS_YMM:
        case ZYDIS_REGCLASS_ZMM:
            result.vector_slot = ZydisRegisterGetId(operand->reg.value) + 1;
            break;
        default: break;
        }
        result.high_byte = operand->reg.value >= ZYDIS_REGISTER_AH &&
                           operand->reg.value <= ZYDIS_REGISTER_BH;
        break;
    case ZYDIS_OPERAND_TYPE_MEMORY:
        result.kind = ZB_OPERAND_MEMORY;
        result.displacement = operand->mem.disp.value;
        result.memory_base = register_slot(operand->mem.base);
        result.memory_index = register_slot(operand->mem.index);
        result.memory_scale = operand->mem.scale;
        result.has_index = operand->mem.index != ZYDIS_REGISTER_NONE;
        result.flat_segment = operand->mem.segment == ZYDIS_REGISTER_SS ||
                              operand->mem.segment == ZYDIS_REGISTER_DS;
        break;
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        result.kind = ZB_OPERAND_IMMEDIATE;
        break;
    default:
        break;
    }
    return result;
}

/* Resolves direct branches and RIP-relative memory operands. */
static bool copy_addresses(const ZydisDecodedInstruction *instruction,
                           const ZydisDecodedOperand *operands, uint64_t address,
                           ZbInstructionAddresses *result)
{
    for (uint8_t i = 0; i < instruction->operand_count_visible; ++i) {
        const ZydisDecodedOperand *operand = &operands[i];
        if (operand->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand->imm.is_relative &&
            (instruction->meta.category == ZYDIS_CATEGORY_CALL ||
             instruction->meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
             instruction->meta.category == ZYDIS_CATEGORY_COND_BR)) {
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(instruction, operand, address,
                                                       &result->branch_target))) {
                return false;
            }
            result->has_branch_target = true;
        }
        if (operand->type == ZYDIS_OPERAND_TYPE_MEMORY && operand->mem.base == ZYDIS_REGISTER_RIP) {
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(instruction, operand, address,
                                                       &result->rip_relative_address))) {
                return false;
            }
            result->has_rip_relative_address = true;
        }
    }
    return true;
}

bool zb_scan_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                    ZbInstructionAddresses *result)
{
    ZydisDecoder decoder;
    ZydisDecoderContext context;
    ZydisDecodedInstruction instruction;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                      ZYDIS_STACK_WIDTH_64)) ||
        !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, &context, bytes, size, &instruction))) {
        return false;
    }
    *result = (ZbInstructionAddresses){ .length = instruction.length };
    if (!(instruction.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) return true;

    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&decoder, &context, &instruction,
                                                operands, instruction.operand_count_visible))) {
        return false;
    }
    return copy_addresses(&instruction, operands, address, result);
}

bool zb_decode_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                      ZbDecodedInstruction *result)
{
    ZydisDecoder decoder;
    ZydisDecodedInstruction instruction;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                        ZYDIS_STACK_WIDTH_64)) ||
        !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes, size, &instruction, operands))) {
        return false;
    }

    *result = (ZbDecodedInstruction){
        .length = instruction.length,
        .address_width = instruction.address_width,
        .operand_count = instruction.operand_count,
        .visible_operand_count = instruction.operand_count_visible,
    };
    switch (instruction.mnemonic) {
    case ZYDIS_MNEMONIC_MOV: result->opcode = ZB_OPCODE_MOV; break;
    case ZYDIS_MNEMONIC_LEA: result->opcode = ZB_OPCODE_LEA; break;
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVUPS:
    case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_MOVDQU:
    case ZYDIS_MNEMONIC_MOVD:
    case ZYDIS_MNEMONIC_MOVQ:
    case ZYDIS_MNEMONIC_MOVSD:
        result->opcode = ZB_OPCODE_VECTOR_MOV; break;
    case ZYDIS_MNEMONIC_XOR: result->opcode = ZB_OPCODE_XOR; break;
    case ZYDIS_MNEMONIC_ADD: result->opcode = ZB_OPCODE_ADD; break;
    case ZYDIS_MNEMONIC_SUB: result->opcode = ZB_OPCODE_SUB; break;
    default: break;
    }
    for (uint8_t i = 0; i < instruction.operand_count; ++i) {
        result->operands[i] = copy_operand(&operands[i]);
    }
    switch (instruction.meta.category) {
    case ZYDIS_CATEGORY_CALL: result->flow = ZB_FLOW_CALL; break;
    case ZYDIS_CATEGORY_RET: result->flow = ZB_FLOW_RETURN; break;
    case ZYDIS_CATEGORY_UNCOND_BR: result->flow = ZB_FLOW_JUMP; break;
    case ZYDIS_CATEGORY_COND_BR: result->flow = ZB_FLOW_CONDITIONAL; break;
    case ZYDIS_CATEGORY_INTERRUPT:
    case ZYDIS_CATEGORY_SYSCALL:
    case ZYDIS_CATEGORY_SYSRET: result->flow = ZB_FLOW_STOP; break;
    default:
        if (instruction.mnemonic == ZYDIS_MNEMONIC_UD2 || instruction.mnemonic == ZYDIS_MNEMONIC_HLT) {
            result->flow = ZB_FLOW_STOP;
        }
        break;
    }
    ZbInstructionAddresses addresses = {0};
    if (!copy_addresses(&instruction, operands, address, &addresses)) return false;
    result->branch_target = addresses.branch_target;
    result->rip_relative_address = addresses.rip_relative_address;
    result->has_branch_target = addresses.has_branch_target;
    result->has_rip_relative_address = addresses.has_rip_relative_address;

    for (size_t i = 0; i < sizeof(result->immediates) / sizeof(result->immediates[0]); ++i) {
        if (instruction.raw.imm[i].size != 0) {
            result->immediates[i] = (ZbDecodedImmediate){
                .value = instruction.raw.imm[i].value.u,
                .byte_offset = instruction.raw.imm[i].offset,
                .bit_size = instruction.raw.imm[i].size,
            };
        }
    }
    return true;
}
