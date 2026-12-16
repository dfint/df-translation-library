#!/usr/bin/env python3
"""Group skipped PE too_long literals by instruction form, consumer, and blocker."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct


def parse_pe_sections(data):
    """Return (virtual_address, virtual_size, raw_offset, raw_size) for each PE section."""
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    sections = []
    for index in range(section_count):
        offset = pe_offset + 24 + optional_size + 40 * index
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, offset + 8)
        sections.append((virtual_address, virtual_size, raw_offset, raw_size))
    return sections


def rva_to_offset(sections, rva):
    """Map a PE RVA to a file offset, or return None if unmapped."""
    for virtual_address, virtual_size, raw_offset, raw_size in sections:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            return raw_offset + (rva - virtual_address)
    return None


def read_report(report):
    """Index literals, references, traces, and summary from an analyze_executable JSONL report."""
    literals = {}
    references = defaultdict(list)
    traces = defaultdict(list)
    summary = None
    for line in report:
        row = json.loads(line)
        kind = row["kind"]
        if kind == "literal":
            literals[row["address"]] = row
        elif kind == "reference":
            references[row["string_address"]].append(row)
        elif kind == "trace":
            traces[(row["string_address"], row["source_address"])].append(row)
        elif kind == "summary":
            summary = row
    return literals, references, traces, summary


def classify_reference(data, sections, ref):
    """Classify the x86-64 instruction loading a PE string reference."""
    if ref["reference_kind"] != "rip_relative":
        return ref["reference_kind"]
    offset = rva_to_offset(sections, ref["source_address"])
    if offset is None or ref["instruction_length"] is None:
        return "unknown"
    insn = data[offset : offset + ref["instruction_length"]]
    cursor = 0
    if cursor < len(insn) and insn[cursor] in (0x66, 0xF2, 0xF3):
        cursor += 1
    rex = insn[cursor] if cursor < len(insn) and 0x40 <= insn[cursor] <= 0x4F else 0
    if rex:
        cursor += 1
    if cursor >= len(insn):
        return "unknown"
    opcode = insn[cursor]
    if opcode == 0x0F and cursor + 1 < len(insn):
        if insn[cursor + 1] in (0x10, 0x28, 0x6F, 0xB6, 0xB7):
            return "simd_or_movzx"
        return f"op_0f_{insn[cursor + 1]:02x}"
    if opcode == 0x8D and cursor + 1 < len(insn):
        reg = ((insn[cursor + 1] >> 3) & 7) + (8 if rex & 4 else 0)
        if reg == 2:
            return "lea_rdx"
        if reg == 8:
            return "lea_r8"
        names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + [f"r{i}" for i in range(8, 16)]
        return f"lea_{names[reg]}"
    if opcode in (0x8A, 0x8B):
        return "mov_load"
    return f"op_{opcode:02x}"


def direct_call_target(data, sections, call_rva):
    """Resolve direct rel32 call targets; return None for indirect or unmapped calls."""
    offset = rva_to_offset(sections, call_rva)
    if offset is None or offset + 5 > len(data) or data[offset] != 0xE8:
        return None
    return call_rva + 5 + struct.unpack_from("<i", data, offset + 1)[0]


def summarize(data, literals, references, traces, summary, top_calls):
    """Summarize remaining too_long literals by instruction class, consumer, and decision."""
    sections = parse_pe_sections(data)
    too_long = [lit for lit in literals.values() if lit["status"] == "too_long"]
    decisions = Counter()
    groups = Counter()
    call_targets = Counter()
    examples = defaultdict(list)

    for lit in too_long:
        refs = references[lit["address"]]
        classes = {classify_reference(data, sections, ref) for ref in refs}
        for ref in refs:
            decisions[str(ref.get("pe_reference_decision"))] += 1
        if not refs:
            group = "no_refs"
        elif classes & {"simd_or_movzx", "mov_load"}:
            group = "inline_simd_or_mov_copy"
        elif classes <= {"lea_rdx", "lea_r8"}:
            ends = set()
            for ref in refs:
                for trace in traces[(ref["string_address"], ref["source_address"])]:
                    if trace["end"] == "call":
                        target = direct_call_target(data, sections, trace["end_address"])
                        if target is not None:
                            call_targets[target] += 1
                        ends.add(f"call:{hex(target)}" if target is not None else "call:indirect")
                    else:
                        ends.add(trace["end"])
            group = "lea_rdx_r8 -> " + ("+".join(sorted(ends)) if len(ends) <= 2 else "mixed")
        elif classes == {"dir64"}:
            group = "dir64_relocation"
        else:
            other_regs = sorted(c for c in classes if c not in ("lea_rdx", "lea_r8"))
            group = "other_ref -> " + (other_regs[0] if len(other_regs) == 1 else "mixed")
        groups[group] += 1
        if len(examples[group]) < 3:
            examples[group].append(lit["text"])

    return {
        "patch_stats": summary.get("patch_stats"),
        "too_long_literals": len(too_long),
        "reference_decisions": dict(decisions.most_common()),
        "too_long_groups": [
            {"group": group, "count": count, "examples": examples[group]}
            for group, count in groups.most_common(25)
        ],
        "top_direct_call_targets": [
            {"target_rva": hex(target), "trace_count": count}
            for target, count in call_targets.most_common(top_calls)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, help="Original PE32+ executable")
    parser.add_argument("report", type=Path, help="JSONL output from analyze_executable")
    parser.add_argument("--top-calls", type=int, default=15, help="Number of direct call targets to include")
    args = parser.parse_args()
    with args.report.open() as report:
        literals, references, traces, summary = read_report(report)
    if summary is None:
        parser.error("report has no summary record")
    print(json.dumps(
        summarize(args.original.read_bytes(), literals, references, traces, summary, args.top_calls),
        ensure_ascii=False,
        indent=2,
    ))


if __name__ == "__main__":
    main()
