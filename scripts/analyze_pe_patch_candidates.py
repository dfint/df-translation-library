#!/usr/bin/env python3
"""Summarize PE pointer-table candidates and unhandled translation references."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct

from coverage_keys import load_uncovered_keys


POINTER_SIZE = 8
RIP_LEA_SIZE = 7
MOV_R8D_PREFIX = b"\x41\xb8"
MOV_R8D_SIZE = 6
REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def read_report(report):
    """Index literals and their references, traces and immediate-length candidates."""
    literals, references = {}, defaultdict(list)
    traces, lengths = defaultdict(list), defaultdict(set)
    summary = None
    for line in report:
        row = json.loads(line)
        match row["kind"]:
            case "literal":
                literals[row["address"]] = row
            case "reference":
                references[row["string_address"]].append(row)
            case "trace" | "length_candidate":
                key = row["string_address"], row["source_address"], row.get("path")
                if row["kind"] == "trace":
                    traces[key[:2]].append(row)
                else:
                    operand = row["operand"]
                    lengths[key].add((row["instruction_address"], operand["byte_offset"], operand["bit_size"]))
            case "summary":
                summary = row
    return literals, references, traces, lengths, summary


def pointer_runs(literals, references):
    """Group adjacent DIR64 cells targeting strings in the report."""
    cells = sorted(
        (ref for refs in references.values() for ref in refs if ref["reference_kind"] == "dir64"),
        key=lambda ref: ref["source_address"],
    )
    runs = []
    for ref in cells:
        if not runs or ref["source_address"] != runs[-1][-1]["source_address"] + POINTER_SIZE:
            runs.append([])
        runs[-1].append(ref)
    return [
        {
            "start_rva": hex(run[0]["source_address"]),
            "cells": [{
                "rva": hex(ref["source_address"]),
                "target": hex(ref["target_address"]),
                "text": ref.get("target_text"),
                "has_translation": literals.get(ref["string_address"], {}).get("translation_bytes") is not None,
                "in_place_candidate": (
                    literals.get(ref["string_address"], {}).get("status_without_overlap") == "patchable"
                ),
            } for ref in run],
        }
        for run in runs
    ]


def reference_shape(image, ref):
    """Describe the common RIP-relative LEA forms by destination register."""
    offset = ref["source_file_offset"]
    code = image[offset:offset + RIP_LEA_SIZE]
    if ref["instruction_length"] == RIP_LEA_SIZE and len(code) == RIP_LEA_SIZE:
        if code[0] & 0xF8 == 0x48 and code[1] == 0x8D and code[2] & 0xC7 == 5:
            register = ((code[2] >> 3) & 7) + (8 if code[0] & 4 else 0)
            return "lea " + REGISTERS[register]
    return f"instruction size {ref['instruction_length']}"


def trace_target(image, ref, trace):
    """Resolve direct call endpoints and retain off-window trace destinations."""
    endpoint = trace.get("end_address")
    if endpoint is None:
        return None
    if trace["end"] == "outside_code":
        return hex(endpoint)
    if trace["end"] != "call":
        return None
    delta = endpoint - ref["source_address"]
    offset = ref["source_file_offset"] + delta
    if delta < 0 or not 0 <= offset <= len(image) - 5 or image[offset] != 0xE8:
        return None
    return hex(endpoint + 5 + struct.unpack_from("<i", image, offset + 1)[0])


def adjacent_r8d(image, ref, original_length):
    """Find adjacent mov r8d immediates matching the original byte length."""
    offset = ref["source_file_offset"]
    if reference_shape(image, ref) != "lea rdx":
        return ()
    sites = (("before_lea", offset - MOV_R8D_SIZE), ("after_lea", offset + RIP_LEA_SIZE))
    return tuple(
        position for position, start in sites
        if 0 <= start <= len(image) - MOV_R8D_SIZE
        and image[start:start + len(MOV_R8D_PREFIX)] == MOV_R8D_PREFIX
        and struct.unpack_from("<I", image, start + len(MOV_R8D_PREFIX))[0] == original_length
    )


def pe_sections(image):
    """Map PE section names to RVA, virtual size, raw offset and raw size."""
    pe_offset, = struct.unpack_from("<I", image, 60)
    count, = struct.unpack_from("<H", image, pe_offset + 6)
    optional_size, = struct.unpack_from("<H", image, pe_offset + 20)
    start = pe_offset + 24 + optional_size
    sections = {}
    for index in range(count):
        name, size, address, raw_size, offset = struct.unpack_from("<8sIIII", image, start + index * 40)
        sections[name.rstrip(b"\0")] = address, size, offset, raw_size
    return sections


def section_bytes(image, section, address, size):
    """Read a range only when it belongs to the named file-backed section."""
    base, virtual_size, offset, raw_size = section
    relative = address - base
    if relative < 0 or relative + size > min(virtual_size, raw_size):
        return None
    start = offset + relative
    return image[start:start + size]


def cmov_payload(original, image, sections, ref, expected_length):
    """Follow either recorded LEA of a conditional pointer/length pair."""
    offset = ref["source_file_offset"]
    address = ref["source_address"]
    alternate = original[offset:offset + 3] == b"\x48\x8d\x0d"
    if alternate:
        offset -= 18
        address -= 18
    if offset < 0 or image[offset] != 0xE9:
        return None
    arm = original[offset:offset + 29]
    if (len(arm) != 29 or arm[:3] != b"\x48\x8d\x15" or arm[7:9] not in (b"\x84\xc0", b"\x85\xc0")
            or arm[9] != 0xB9 or arm[14:16] != b"\x44\x0f" or arm[17] != 0xC1
            or arm[18:21] != b"\x48\x8d\x0d" or arm[25:27] != b"\x48\x0f" or arm[28] != 0xD1
            or arm[16] != arm[27] or arm[16] >> 4 != 4):
        return None
    stub_address = address + 5 + struct.unpack_from("<i", image, offset + 1)[0]
    stub = section_bytes(image, sections[b".dfcp"], stub_address, 40)
    if (stub is None or stub[:2] != MOV_R8D_PREFIX or stub[6:9] != arm[:3]
            or stub[13:16] != arm[7:10] or stub[20:24] != arm[14:18]
            or stub[24:27] != arm[18:21] or stub[31:35] != arm[25:29]
            or stub[35] != 0xE9 or stub_address + 40 + struct.unpack_from("<i", stub, 36)[0] != address + 29):
        return None
    load, operand = (24, 16) if alternate else (6, 2)
    if struct.unpack_from("<I", stub, operand)[0] != expected_length:
        return None
    return stub_address + load + RIP_LEA_SIZE + struct.unpack_from("<i", stub, load + 3)[0]


def redirected_payload(image, sections, address, offset, expected_length):
    """Find the translation targeted by a direct LEA or a verified .dfcp arm."""
    code = image[offset:offset + RIP_LEA_SIZE]
    if len(code) != RIP_LEA_SIZE:
        return None
    if code[0] == 0xE9:
        if b".dfcp" not in sections:
            return None
        address += 5 + struct.unpack_from("<i", code, 1)[0]
        code = section_bytes(image, sections[b".dfcp"], address, 18)
        # The first reference of a paired patch goes through the relocated test.
        # The taken arm is the one that used the first reference in the original.
        if code is not None and code[:2] in (b"\x84\xc0", b"\x85\xc0") and code[2:4] == b"\x74\x12":
            address += 4 + code[3]
            code = section_bytes(image, sections[b".dfcp"], address, 18)
        if code is None or code[:3] != b"\x48\x8d\x15" or code[7:9] != MOV_R8D_PREFIX:
            return None
        jump = 13
        if code[13:15] in (b"\x41\xbf", b"\x41\xbd"):
            uses_r13 = code[13:15] == b"\x41\xbd"
            code = section_bytes(image, sections[b".dfcp"], address, 24)
            if code is None:
                return None
            object_move = 19
            if uses_r13 and code[19:21] == b"\x41\xbc":
                code = section_bytes(image, sections[b".dfcp"], address, 30)
                if code is None:
                    return None
                object_move += 6
            jump = object_move
            if code[jump] != 0xE9:
                rex, opcode, modrm = code[object_move:object_move + 3]
                if rex not in (0x48, 0x49) or opcode != 0x8B or modrm & 0xF8 != 0xC8:
                    return None
                jump += 3
                code = section_bytes(image, sections[b".dfcp"], address, jump + 5)
                if code is None:
                    return None
        if code[jump] != 0xE9:
            return None
        if struct.unpack_from("<I", code, 9)[0] != expected_length:
            return None
        continuation = address + jump + 5 + struct.unpack_from("<i", code, jump + 1)[0]
        if section_bytes(image, sections[b".text"], continuation, 1) is None:
            return None
    elif code[:3] not in (b"\x48\x8d\x15", b"\x4c\x8d\x05"):
        return None
    return address + RIP_LEA_SIZE + struct.unpack_from("<i", code, 3)[0]


def was_patched(original, patched, sections, literal, refs):
    """Detect an in-place resize or a reference redirected to a translation."""
    offset = literal["file_offset"]
    end = offset + literal["original_bytes"] + 1
    if original[offset:end] != patched[offset:end]:
        return True
    length = literal["translation_bytes"]
    for ref in refs:
        if ref["reference_kind"] != "rip_relative" or ref["offset_in_string"]:
            continue
        shape = reference_shape(original, ref)
        target = None
        if shape in ("lea rdx", "lea rcx") and b".dfcp" in sections:
            target = cmov_payload(original, patched, sections, ref, length)
        if target is None and shape in ("lea rdx", "lea r8"):
            target = redirected_payload(patched, sections, ref["source_address"], ref["source_file_offset"], length)
        if target is None and shape == "lea rdx":
            start = ref["source_file_offset"] - MOV_R8D_SIZE
            if (start >= 0 and original[start:start + 2] == MOV_R8D_PREFIX
                    and struct.unpack_from("<I", original, start + 2)[0] == literal["original_bytes"]
                    and patched[ref["source_file_offset"]] == 0x90 and patched[start] == 0xE9):
                target = redirected_payload(patched, sections, ref["source_address"] - MOV_R8D_SIZE, start, length)
        if target is not None:
            payload = section_bytes(patched, sections[b".dftr"], target, length + 1)
            if payload is not None and payload.endswith(b"\0") and b"\0" not in payload[:-1]:
                return True
    return False


def dictionary_key(literal):
    """Read the original bytes from either JSON representation of the literal."""
    text = literal["text"]
    return text.encode() if isinstance(text, str) else bytes(text)


def group_growth(image, literals, references, traces, lengths, patched=None, uncovered=None):
    """Group unmatched growth sites by pointer register, endpoint and length encoding."""
    counts = Counter()
    groups = defaultdict(set)
    examples = defaultdict(list)
    blockers = defaultdict(Counter)
    unsupported_targets = defaultdict(set)
    observed_blockers = defaultdict(set)
    patched_keys = set()
    unsupported_sites = defaultdict(set)
    sections = pe_sections(patched) if patched is not None else None
    for address, literal in literals.items():
        status = literal["status"]
        initial = literal["status_without_overlap"]
        if literal["translation_bytes"] is None:
            continue
        key_text = dictionary_key(literal)
        if uncovered is not None and key_text not in uncovered:
            continue
        if patched is not None and was_patched(image, patched, sections, literal, references[address]):
            patched_keys.add(key_text)
            continue
        if initial not in {"length_analysis_required", "too_long"} or status == "patchable_with_padding":
            observed_blockers[key_text].add(None)
            continue
        if status not in {"length_analysis_required", "too_long"}:
            observed_blockers[key_text].add(None)
        counts[status] += 1
        rejected = {
            ref["pe_relocation"] for ref in references[address]
            if ref.get("pe_relocation") not in (None, "supported")
        }
        if not references[address]:
            observed_blockers[key_text].add(None)
        for ref in references[address]:
            if ref["reference_kind"] != "rip_relative" or ref["offset_in_string"]:
                observed_blockers[key_text].add(None)
                continue
            source = ref["source_address"]
            shape = reference_shape(image, ref)
            adjacent = adjacent_r8d(image, ref, literal["original_bytes"])
            for trace in traces[address, source] or [{"end": "no_trace"}]:
                shapes = set()
                for instruction, byte_offset, bit_size in lengths[address, source, trace.get("path")]:
                    offset = ref["source_file_offset"] + instruction - source
                    if 0 <= offset <= len(image) - byte_offset:
                        shapes.add(f"{image[offset:offset + byte_offset].hex()}:{bit_size}")
                target = trace_target(image, ref, trace)
                if ref.get("pe_relocation") == "unsupported_consumer":
                    endpoint = trace["end"], target
                    unsupported_targets[endpoint].add(address)
                    unsupported_sites[endpoint].add(source)
                    observed_blockers[key_text].add(endpoint if target is not None else None)
                else:
                    observed_blockers[key_text].add(None)
                key = initial, status, shape, trace["end"], target, tuple(sorted(shapes)), adjacent
                if address in groups[key]:
                    continue
                groups[key].add(address)
                blockers[key].update(rejected)
                if len(examples[key]) < 3:
                    examples[key].append({"text": literal["text"], "source": hex(source)})
    rows = []
    for key, addresses in groups.items():
        initial, status, shape, ending, target, operands, adjacent = key
        rows.append({
            "initial_status": initial, "status": status, "reference_shape": shape,
            "trace_end": ending, "target_rva": target, "length_candidate_encodings": operands,
            "adjacent_r8d_loads": adjacent,
            "distinct_literals": len(addresses), "examples": examples[key],
            "distinct_keys": len({dictionary_key(literals[address]) for address in addresses}),
            "blockers_by_distinct_literal": dict(blockers[key].most_common()),
        })
    rows.sort(key=lambda row: -row["distinct_keys" if uncovered is not None else "distinct_literals"])
    targets = []
    for endpoint, addresses in sorted(unsupported_targets.items(), key=lambda item: -len(item[1])):
        ending, target = endpoint
        keys = {dictionary_key(literals[address]) for address in addresses}
        targets.append({
            "trace_end": ending,
            "target_rva": target,
            "distinct_literals": len(addresses),
            "distinct_reference_sites": len(unsupported_sites[endpoint]),
            "distinct_keys": len(keys),
            "keys_with_only_this_observed_blocker": sum(
                key not in patched_keys and observed_blockers[key] == {endpoint}
                for key in keys
            ) if target is not None else 0,
        })
    if uncovered is not None:
        targets.sort(key=lambda row: -row["distinct_keys"])
    return dict(counts), rows, targets


def main():
    """Read the PE and its complete analyzer report and write JSON to stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--patched", type=Path, help="Exclude literals already translated in this PE")
    parser.add_argument("--coverage", type=Path, help="Keep only keys without an applied replacement")
    args = parser.parse_args()
    with args.report.open() as report:
        literals, references, traces, lengths, summary = read_report(report)
    if summary is None:
        parser.error("report has no summary record")
    runs = pointer_runs(literals, references)
    patched = args.patched.read_bytes() if args.patched else None
    uncovered = load_uncovered_keys(args.coverage) if args.coverage else None
    counts, groups, unsupported_targets = group_growth(
        args.original.read_bytes(), literals, references, traces, lengths, patched, uncovered
    )
    tables = [run for run in runs if len(run["cells"]) >= 2]
    print(json.dumps({
        "analyzer_summary": summary,
        "filtered_to_uncovered_keys": uncovered is not None,
        "dir64_cells": sum(len(run["cells"]) for run in runs),
        "adjacent_dir64_runs": len(tables),
        "translated_targets_in_adjacent_runs": len({
            cell["target"] for run in tables for cell in run["cells"] if cell["has_translation"]
        }),
        "in_place_targets_in_adjacent_runs": len({
            cell["target"] for run in tables for cell in run["cells"] if cell["in_place_candidate"]
        }),
        "dir64_runs": runs,
        "unhandled_growth_by_status": counts,
        "reference_groups": groups,
        "unsupported_consumer_trace_targets": unsupported_targets,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
