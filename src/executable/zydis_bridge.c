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
    for (uint8_t i = 0; i < instruction.operand_count_visible; ++i) {
        const ZydisDecodedOperand *operand = &operands[i];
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
