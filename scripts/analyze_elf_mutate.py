#!/usr/bin/env python3
"""Survey fixed-length _M_mutate sites for remaining long ELF translations."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess

from analyze_elf_untranslated_calls import (
    call_destination, classify, load_report, reference_shape, sections, symbol_names,
)


INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*))?$")
BRANCH_TARGET = re.compile(r"^([0-9a-f]+)(?:\s|$)")
LENGTH_MOVE = re.compile(r"^r8d,\s*0x([0-9a-f]+)$")
R8 = re.compile(r"^r8(?:d|w|b)?(?:,|$)")
IMMEDIATE = re.compile(r",\s*0x([0-9a-f]+)$")
LOOKBACK = 64
ALTERNATIVE_WINDOW = 96
POST_CALL_WINDOW = 64
POINTER_LOAD = re.compile(r"^rax,QWORD PTR \[(rbp|rsp)([+-]0x[0-9a-f]+)?\]$")
SIZE_STORE = re.compile(r"^QWORD PTR \[(rbp|rsp)([+-]0x[0-9a-f]+)?\],0x([0-9a-f]+)$")
TERMINATOR_STORE = re.compile(r"^BYTE PTR \[rax\+0x([0-9a-f]+)\],0x0$")
ADDRESS = re.compile(r"^\[(r(?:[abcd]x|[sb]p|[sd]i|[89]|1[0-5]))([+-]0x[0-9a-f]+)?\]$")
REGISTER_ALIASES = {
    alias: register
    for register, aliases in {
        "rax": ("eax", "ax", "al", "ah"), "rbx": ("ebx", "bx", "bl", "bh"),
        "rcx": ("ecx", "cx", "cl", "ch"), "rdx": ("edx", "dx", "dl", "dh"),
        "rbp": ("ebp", "bp", "bpl"), "rsp": ("esp", "sp", "spl"),
        "rdi": ("edi", "di", "dil"), "rsi": ("esi", "si", "sil"),
        **{f"r{n}": (f"r{n}d", f"r{n}w", f"r{n}b") for n in range(8, 16)},
    }.items()
    for alias in (register, *aliases)
}


def collect_sites(original, patched, code, translation_section, targets, report):
    """Keeps remaining literals and all of their traced _M_mutate call sites."""
    literals, references, traces = load_report(report)
    for address, literal in literals.items():
        refs = references[address]
        if classify(original, patched, translation_section, literal, refs) != "other_reference_shapes":
            continue
        sites = set()
        for ref in refs:
            if reference_shape(original, ref) != "lea rcx":
                continue
            source = ref["source_address"]
            for trace in traces[address, source]:
                endpoint = trace.get("end_address")
                if trace["end"] == "call" and endpoint is not None:
                    if call_destination(original, code, endpoint) in targets:
                        sites.add((source, endpoint))
        if sites:
            yield literal, len(refs), sorted(sites)


def disassemble(binary, starts, stops, callback):
    """Streams instruction windows from a single objdump pass."""
    command = ["objdump", "-d", "-j", ".text", "-w", "-M", "intel", "--no-show-raw-insn", "--", binary]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        window = 0
        for line in process.stdout:
            match = INSTRUCTION.match(line)
            if not match:
                continue
            address = int(match[1], 16)
            while window < len(stops) and address >= stops[window]:
                window += 1
            mnemonic = match[2]
            operands = (match[3] or "").split("#", 1)[0].strip()
            in_window = window < len(starts) and starts[window] <= address
            if in_window or mnemonic.startswith("j"):
                callback(address, mnemonic, operands, in_window)
        if process.wait():
            raise subprocess.CalledProcessError(process.returncode, command)


def merged_windows(sites):
    """Merges overlapping disassembly windows into sorted intervals."""
    starts, stops = [], []
    for start, stop in sorted(sites):
        if stops and start <= stops[-1]:
            stops[-1] = max(stops[-1], stop)
        else:
            starts.append(start)
            stops.append(stop)
    return starts, stops


def collect_instructions(binary, sites):
    """Indexes nearby instructions and direct jumps into the selected blocks."""
    starts, stops = merged_windows((source - LOOKBACK, call + POST_CALL_WINDOW) for source, call in sites)
    instructions = {}
    incoming = defaultdict(list)
    def record(address, mnemonic, operands, in_window):
        if in_window:
            instructions[address] = mnemonic, operands
        if mnemonic.startswith("j") and (target := BRANCH_TARGET.match(operands)):
            destination = int(target[1], 16)
            window = bisect_left(stops, destination + 1)
            if window < len(starts) and starts[window] <= destination:
                incoming[destination].append((address, mnemonic))
    disassemble(binary, starts, stops, record)
    return instructions, incoming


def find_length(instructions, addresses, source, call, expected):
    """Finds a matching R8D assignment in a bounded straight-line window."""
    begin = bisect_left(addresses, source - LOOKBACK)
    end = bisect_left(addresses, call)
    if call not in instructions or source not in instructions:
        return "undecoded_call_site", None
    for address in reversed(addresses[begin:end]):
        mnemonic, operands = instructions[address]
        if mnemonic.startswith(("j", "call", "ret")):
            return "control_flow_boundary", None
        if R8.match(operands):
            match = LENGTH_MOVE.fullmatch(operands)
            if mnemonic == "mov" and match and int(match[1], 16) == expected:
                return "matching_local_immediate", address
            return "different_r8_definition", None
    return "no_local_r8_definition", None


def block_start(instructions, addresses, source, length):
    """Extends the block before the length assignment to catch earlier jump entries."""
    start = min(source, length or source)
    for address in reversed(addresses[bisect_left(addresses, source - LOOKBACK):bisect_left(addresses, start)]):
        mnemonic, _ = instructions[address]
        if mnemonic.startswith(("j", "call", "ret")) or mnemonic in {"int3", "hlt", "ud2"}:
            break
        start = address
    return start


def inspect_alternatives(binary, branches):
    """Collects immediate stores and loads near conditional fallthroughs."""
    starts, stops = merged_windows((address, address + ALTERNATIVE_WINDOW) for address in branches)
    instructions = {}
    def record(address, mnemonic, operands, in_window):
        if in_window:
            instructions[address] = mnemonic, operands
    disassemble(binary, starts, stops, record)
    return instructions, sorted(instructions)


def immediate_evidence(instructions, addresses, branch, text):
    """Lists nearby immediate fragments of the literal on a fallthrough path."""
    start = bisect_left(addresses, branch + 1)
    found = []
    for address in addresses[start:bisect_left(addresses, branch + ALTERNATIVE_WINDOW)]:
        mnemonic, operands = instructions[address]
        if mnemonic.startswith(("j", "call", "ret")):
            break
        immediate = IMMEDIATE.search(operands)
        if mnemonic not in {"mov", "movabs"} or not immediate:
            continue
        value = int(immediate[1], 16)
        fragment = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "little")
        if len(fragment) >= 3 and fragment in text:
            found.append(hex(address))
    return found


def post_call_evidence(instructions, addresses, call, length):
    """Finds nearby stores of the old length or NUL at that displacement."""
    begin = bisect_left(addresses, call + 1)
    end = bisect_left(addresses, call + POST_CALL_WINDOW)
    stores = []
    rejoin = None
    for address in addresses[begin:end]:
        mnemonic, operands = instructions[address]
        if mnemonic == "jmp" and (target := BRANCH_TARGET.match(operands)):
            rejoin = f"0x{target[1]}"
        if mnemonic.startswith(("j", "call", "ret")):
            break
        if mnemonic != "mov" or not operands.startswith(("BYTE PTR [", "QWORD PTR [")):
            continue
        displacement = f"+0x{length:x}]"
        if operands.endswith(f",0x{length:x}") or operands.endswith(f"{displacement},0x0"):
            stores.append(hex(address))
    return rejoin, stores


def verify_finalization(instructions, addresses, call, length):
    """Matches the data-pointer load, adjacent size field and terminator store."""
    start = bisect_left(addresses, call + 1)
    stop = bisect_left(addresses, call + POST_CALL_WINDOW)
    pointer = None
    size_store = None
    for address in addresses[start:stop]:
        mnemonic, operands = instructions[address]
        if mnemonic.startswith(("j", "call", "ret")):
            break
        if mnemonic == "mov" and (load := POINTER_LOAD.fullmatch(operands)):
            if pointer is not None:
                break
            pointer = (load[1], int(load[2] or "0", 0), address)
            continue
        if pointer and mnemonic == "mov":
            if (store := SIZE_STORE.fullmatch(operands)) and (
                store[1], int(store[2] or "0", 0), int(store[3], 16)
            ) == (pointer[0], pointer[1] + 8, length):
                size_store = address
                continue
            if (store := TERMINATOR_STORE.fullmatch(operands)) and int(store[1], 16) == length:
                if size_store is not None:
                    return {
                        "data_pointer_load": hex(pointer[2]),
                        "size_store": hex(size_store),
                        "terminator_store": hex(address),
                        "object_base": pointer[0],
                        "object_displacement": pointer[1],
                    }
        if pointer and re.match(r"^(?:[er]ax|ax|al|ah|[er]sp|[er]bp),", operands):
            break
    return None


def resolve_receiver(instructions, addresses, row):
    """Traces register copies and address calculations backward within one block."""
    finalization = row["finalization"]
    receiver = ("rdi", 0)
    object_slot = (finalization["object_base"], finalization["object_displacement"])
    call = int(row["call"], 16)
    start = bisect_left(addresses, int(row["source"], 16) - LOOKBACK)
    end = bisect_left(addresses, call)
    for address in reversed(addresses[start:end]):
        mnemonic, operands = instructions[address]
        if mnemonic.startswith(("j", "call", "ret")) or mnemonic in {"leave", "enter", "xchg"}:
            return None
        destination, _, source = operands.partition(",")
        register = REGISTER_ALIASES.get(destination)
        if mnemonic in {"push", "pop"} and "rsp" in (receiver[0], object_slot[0]):
            return None
        if mnemonic in {"cmp", "test", "nop"} or register not in (receiver[0], object_slot[0]):
            continue
        if destination != register:
            return None
        if mnemonic == "mov" and source in REGISTER_ALIASES and REGISTER_ALIASES[source] == source:
            replacement = (source, 0)
        elif mnemonic == "lea" and (expression := ADDRESS.fullmatch(source)):
            replacement = (expression[1], int(expression[2] or "0", 0))
        else:
            return None
        if receiver[0] == register:
            receiver = (replacement[0], receiver[1] + replacement[1])
        if object_slot[0] == register:
            object_slot = (replacement[0], object_slot[1] + replacement[1])
        if receiver == object_slot:
            return hex(address)
    return None


def summarize(binary, candidates, original, code):
    """Reports local length operands and evidence of alternative inline copies."""
    sites = [site for _, _, matches in candidates for site in matches]
    instructions, incoming = collect_instructions(binary, sites)
    addresses = sorted(instructions)
    rows = []
    branches = set()
    for literal, reference_count, matches in candidates:
        for source, call in matches:
            status, length = find_length(instructions, addresses, source, call, literal["original_bytes"])
            entries = {
                (origin, mnemonic, destination)
                for destination in addresses[
                    bisect_left(addresses, block_start(instructions, addresses, source, length))
                    : bisect_left(addresses, call + 1)
                ]
                for origin, mnemonic in incoming[destination]
            }
            conditional = {origin for origin, mnemonic, _ in entries if mnemonic != "jmp"}
            branches.update(conditional)
            rows.append((literal, reference_count, source, call, status, length, entries, conditional))

    alternate, alternate_addresses = inspect_alternatives(binary, branches)
    counts = Counter()
    strings = defaultdict(set)
    results = []
    by_literal = defaultdict(list)
    for literal, reference_count, source, call, status, length, entries, conditional in rows:
        encoded = literal["text"]
        text = encoded.encode() if isinstance(encoded, str) else bytes(encoded)
        evidence = {hex(branch): matches for branch in sorted(conditional)
                    if (matches := immediate_evidence(alternate, alternate_addresses, branch, text))}
        signals = [status]
        if conditional:
            signals.append("conditional_entry")
        if evidence:
            signals.append("literal_fragment_on_fallthrough")
        if reference_count > 1:
            signals.append("multiple_literal_references")
        rejoin, stores = post_call_evidence(instructions, addresses, call, literal["original_bytes"])
        if rejoin:
            signals.append("post_call_jump")
        if stores:
            signals.append("possible_post_call_length_stores")
        for signal in signals:
            counts[signal] += 1
            strings[signal].add(literal["address"])
        result = {
            "text": encoded, "literal": hex(literal["address"]), "reference_count": reference_count,
            "original_bytes": literal["original_bytes"],
            "translation_bytes": literal["translation_bytes"],
            "source": hex(source), "call": hex(call), "length_status": status,
            "length_instruction": hex(length) if length is not None else None,
            "incoming_jumps": [{"source": hex(origin), "mnemonic": mnemonic, "target": hex(target)}
                               for origin, mnemonic, target in sorted(entries)],
            "fallthrough_literal_fragments": evidence,
            "post_call_jump_target": rejoin,
            "possible_post_call_length_stores": stores,
        }
        results.append(result)
        by_literal[literal["address"]].append(result)
    single_sites = [rows[0] for rows in by_literal.values() if len(rows) == 1 and rows[0]["reference_count"] == 1]
    isolated = [row for row in single_sites if row["length_instruction"] and
                not row["incoming_jumps"] and not row["post_call_jump_target"]]
    for row in isolated:
        row["finalization"] = verify_finalization(
            instructions, addresses, int(row["call"], 16), row["original_bytes"],
        )
        if row["finalization"]:
            row["length_operands"] = length_operands(original, code, addresses, row)
            row["receiver_match_instruction"] = resolve_receiver(instructions, addresses, row)
            row["translation_fits_signed_disp8"] = 0 < row["translation_bytes"] <= 127
    return {
        "candidate_literals": len(candidates), "candidate_sites": len(rows),
        "sites_by_signal": dict(counts),
        "literals_by_signal": {signal: len(items) for signal, items in strings.items()},
        "single_reference_local_length_without_observed_jumps": len(isolated),
        "isolated_sites_with_matched_finalization": sum(row["finalization"] is not None for row in isolated),
        "isolated_sites_with_verified_operand_bytes": sum(bool(row.get("length_operands")) for row in isolated),
        "isolated_sites_with_verified_receiver": sum(bool(row.get("receiver_match_instruction")) for row in isolated),
        "isolated_sites_with_fitting_translation": sum(
            bool(row.get("translation_fits_signed_disp8")) for row in isolated
        ),
        "isolated_sites_with_receiver_and_fitting_operands": sum(
            bool(row.get("length_operands") and row.get("receiver_match_instruction") and
                 row.get("translation_fits_signed_disp8")) for row in isolated
        ),
        "sites": results,
    }


def length_operands(original, code, addresses, row):
    """Verifies the encoded immediate and displacement fields against the old length."""
    _, base, offset = code
    result = {}
    for name, location, width, last_bytes in (
        ("argument", row["length_instruction"], 4, 0),
        ("size", row["finalization"]["size_store"], 4, 0),
        ("terminator_displacement", row["finalization"]["terminator_store"], 1, 1),
    ):
        instruction = int(location, 16)
        following = bisect_left(addresses, instruction) + 1
        if following >= len(addresses):
            return None
        end = addresses[following]
        if not width + last_bytes < end - instruction <= 15:
            return None
        operand = end - width - last_bytes
        file_offset = offset + operand - base
        encoded = original[file_offset:file_offset + width]
        if len(encoded) != width or int.from_bytes(encoded, "little") != row["original_bytes"]:
            return None
        result[name] = {"address": hex(operand), "file_offset": file_offset, "width": width}
    return result


def main():
    """Runs the survey against a matching original, patched image and JSONL report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("patched", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    layout = sections(args.original)
    patched_layout = sections(args.patched)
    translation = patched_layout.get(".dftr")
    if translation is None or layout.get(".text") != patched_layout.get(".text"):
        parser.error("expected matching .text layouts and a translation section in the patched file")
    targets = {address for address, name in symbol_names(args.original, layout).items()
               if "basic_string<char," in name and "::_M_mutate(" in name}
    if not targets:
        parser.error("no exported std::string::_M_mutate symbol found")
    original = args.original.read_bytes()
    candidates = list(collect_sites(
        original, args.patched.read_bytes(), layout[".text"],
        translation, targets, args.report,
    ))
    print(json.dumps(summarize(args.original, candidates, original, layout[".text"]), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
