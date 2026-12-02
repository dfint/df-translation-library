#include "zydis_bridge.h"
#include <Zydis.h>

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
    return true;
}
