#include "zydis_bridge.h"
#include <Zydis.h>

/* Maps x86 register aliases to a one-based general-purpose register slot. */
static uint8_t register_slot(ZydisRegister reg)
{
    reg = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
    return reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15 ? reg - ZYDIS_REGISTER_RAX + 1 : 0;
}

/* Tracks only low register aliases and simple, unindexed memory writes. */
static void decode_effects(const ZydisDecodedInstruction *instruction,
                           const ZydisDecodedOperand *operands, DfEffects *effects)
{
    unsigned memory_writes = 0;
    for (uint8_t i = 0; i < instruction->operand_count; ++i) {
        const ZydisDecodedOperand *op = &operands[i];
        if (!(op->actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            continue;
        }
        if (op->type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const uint8_t slot = register_slot(op->reg.value);
            if (slot) {
                effects->registers_written |= 1u << (slot - 1);
            }
        } else if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            ++memory_writes;
            effects->writes_memory = true;
            if (memory_writes == 1 && op->mem.index == ZYDIS_REGISTER_NONE &&
                (op->mem.segment == ZYDIS_REGISTER_SS || op->mem.segment == ZYDIS_REGISTER_DS) &&
                instruction->address_width == 64 && op->size > 0 && op->size % 8 == 0) {
                effects->memory_base = register_slot(op->mem.base);
                effects->displacement = op->mem.disp.value;
                effects->memory_width = op->size / 8;
            } else {
                effects->memory_base = 0;
            }
        }
    }
    if (instruction->operand_count_visible != 2) {
        return;
    }
    const ZydisDecodedOperand *dst = &operands[0];
    const ZydisDecodedOperand *src = &operands[1];
    if (dst->size == 0 || dst->size > 64 || dst->size % 8 != 0) {
        return;
    }
    if (dst->type == ZYDIS_OPERAND_TYPE_REGISTER &&
        !(dst->reg.value >= ZYDIS_REGISTER_AH && dst->reg.value <= ZYDIS_REGISTER_BH)) {
        effects->destination_register = register_slot(dst->reg.value);
    } else if (dst->type != ZYDIS_OPERAND_TYPE_MEMORY || !effects->memory_base) {
        return;
    }
    if (instruction->mnemonic == ZYDIS_MNEMONIC_MOV) {
        if (src->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            effects->immediate_source = true;
        } else if (src->type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   !(src->reg.value >= ZYDIS_REGISTER_AH && src->reg.value <= ZYDIS_REGISTER_BH)) {
            effects->source_register = register_slot(src->reg.value);
            effects->source_size = src->size / 8;
        }
    } else if (instruction->mnemonic == ZYDIS_MNEMONIC_XOR &&
               effects->destination_register && src->type == ZYDIS_OPERAND_TYPE_REGISTER &&
               src->reg.value == dst->reg.value) {
        effects->zero_source = true;
    }
    effects->move_width = dst->size / 8;
}

bool df_decode_x86_64(const uint8_t *bytes, size_t size, uint64_t address,
                      DfDecodedInstruction *result)
{
    ZydisDecoder decoder;
    ZydisDecodedInstruction instruction;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                        ZYDIS_STACK_WIDTH_64)) ||
        !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes, size, &instruction, operands))) {
        return false;
    }

    *result = (DfDecodedInstruction){.length = instruction.length};
    switch (instruction.meta.category) {
    case ZYDIS_CATEGORY_CALL: result->flow = DF_FLOW_CALL; break;
    case ZYDIS_CATEGORY_RET: result->flow = DF_FLOW_RETURN; break;
    case ZYDIS_CATEGORY_UNCOND_BR: result->flow = DF_FLOW_JUMP; break;
    case ZYDIS_CATEGORY_COND_BR: result->flow = DF_FLOW_CONDITIONAL; break;
    case ZYDIS_CATEGORY_INTERRUPT:
    case ZYDIS_CATEGORY_SYSCALL:
    case ZYDIS_CATEGORY_SYSRET: result->flow = DF_FLOW_STOP; break;
    default:
        if (instruction.mnemonic == ZYDIS_MNEMONIC_UD2 || instruction.mnemonic == ZYDIS_MNEMONIC_HLT) {
            result->flow = DF_FLOW_STOP;
        }
        break;
    }
    for (uint8_t i = 0; i < instruction.operand_count_visible; ++i) {
        const ZydisDecodedOperand *operand = &operands[i];
        if (operand->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand->imm.is_relative &&
            (result->flow == DF_FLOW_CALL || result->flow == DF_FLOW_JUMP ||
             result->flow == DF_FLOW_CONDITIONAL)) {
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, operand, address,
                                                       &result->branch_target))) {
                return false;
            }
            result->has_branch_target = true;
        }
        if (operand->type == ZYDIS_OPERAND_TYPE_MEMORY && operand->mem.base == ZYDIS_REGISTER_RIP) {
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, operand, address,
                                                       &result->rip_relative_address))) {
                return false;
            }
            result->has_rip_relative_address = true;
        }
    }

    for (size_t i = 0; i < sizeof(result->immediates) / sizeof(result->immediates[0]); ++i) {
        if (instruction.raw.imm[i].size != 0) {
            result->immediates[i] = (DfDecodedImmediate){
                .value = instruction.raw.imm[i].value.u,
                .byte_offset = instruction.raw.imm[i].offset,
                .bit_size = instruction.raw.imm[i].size,
            };
        }
    }
    decode_effects(&instruction, operands, &result->effects);
    return true;
}
