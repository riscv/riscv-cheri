#!/usr/bin/env python3
import sys
from rvy_instruction_encodings import get_custom3_insts

def field_name(cell):
    return cell.name.replace("{", "").replace("}", "").split("≠")[0].split("=")[0].split("[")[0]


def generate_sail():
    instructions = get_custom3_insts()

    encdec_lines = []
    assembly_lines = []

    for insn in instructions:
        cells = sorted(insn.cells, key=lambda c: c.start)

        ast_args = []
        widths = {}
        for cell in cells:
            if not cell.is_fixed:
                name = field_name(cell)
                if name not in ast_args:
                    ast_args.append(name)
                # A field split across several cells (e.g. the SY offset) is one value.
                widths[name] = widths.get(name, 0) + cell.start - cell.end + 1

        ast_name = insn.name.upper().replace(".", "_")
        inst_name = insn.name.lower().replace(".", "_")

        args_str = ", ".join(ast_args)

        # encdec
        encdec_parts = []
        remaining = dict(widths)
        for cell in reversed(cells): # MSB to LSB
            if cell.is_fixed:
                encdec_parts.append(f"0b{cell.bit_str}")
            else:
                name = field_name(cell)
                length = cell.start - cell.end + 1
                if name in ("rd", "rs1", "rs2", "rs3", "cd", "cs1", "cs2"):
                    encdec_parts.append(f"encdec_reg({name})")
                elif name in ("aq", "rl"):
                    encdec_parts.append(f"bool_bit({name})")
                elif widths[name] != length:
                    # Slices of a split field, from its most significant bits down.
                    hi = remaining[name] - 1
                    remaining[name] -= length
                    encdec_parts.append(f"{name}[{hi}..{remaining[name]}]")
                else:
                    encdec_parts.append(f"{name} : bits({length})")

        encdec = f"mapping clause encdec = {ast_name}({args_str}) if cheri_registers_enabled()\n"
        encdec += f"  <-> {' @ '.join(encdec_parts)} if cheri_registers_enabled()"
        encdec_lines.append(encdec)

        # assembly
        asm_parts = [f'"{inst_name}"']
        if "aq" in ast_args and "rl" in ast_args:
            # Ordering bits are a mnemonic suffix, not operands.
            asm_parts.append("maybe_aqrl(aq, rl)")
        operands = [arg for arg in ast_args if arg not in ("aq", "rl")]
        for i, arg in enumerate(operands):
            if i == 0:
                asm_parts.append("spc()")
            else:
                asm_parts.append("sep()")

            if arg in ("cd", "cs1", "cs2"):
                asm_parts.append(f"cap_reg_name({arg})")
            elif arg in ("rd", "rs1", "rs2", "rs3"):
                asm_parts.append(f"reg_name({arg})")
            else:
                asm_parts.append(f"hex_bits_{widths[arg]}({arg})")

        assembly = f"mapping clause assembly = {ast_name}({args_str})\n"
        assembly += f"  <-> {' ^ '.join(asm_parts)}"
        assembly_lines.append(assembly)

    print("// --- encdec clauses ---")
    for line in encdec_lines:
        print(line)

    print("\n// --- assembly clauses ---")
    for line in assembly_lines:
        print(line)

if __name__ == "__main__":
    generate_sail()
