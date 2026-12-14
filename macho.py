"""Edits to the thin Mach-O slices of the local DaisyDisk build."""

import re
import struct


def add_library(binary, install_name):
    """Append a load command in the existing header padding, without moving code."""
    magic, _, _, file_type, count, size, _, _ = struct.unpack_from('<8I', binary)
    if magic != 0xfeedfacf or file_type != 2:
        raise ValueError('expected a thin, 64-bit Mach-O executable')
    offset = 32
    end = offset + size
    first_data = len(binary)
    text = None
    for _ in range(count):
        kind, length = struct.unpack_from('<II', binary, offset)
        if length < 8 or offset + length > end:
            raise ValueError('invalid Mach-O load command')
        if kind == 0x19:  # LC_SEGMENT_64
            file_offset, file_size = struct.unpack_from('<QQ', binary, offset + 40)
            if file_offset and file_size:
                first_data = min(first_data, file_offset)
            sections, = struct.unpack_from('<I', binary, offset + 64)
            if 72 + sections * 80 > length:
                raise ValueError('invalid Mach-O section table')
            for section in range(offset + 72, offset + 72 + sections * 80, 80):
                name, segment, _, section_size, start = struct.unpack_from('<16s16sQQI', binary, section)
                if start and section_size:
                    first_data = min(first_data, start)
                if name.rstrip(b'\0') == b'__text' and segment.rstrip(b'\0') == b'__TEXT':
                    text = (start, start + section_size)
        offset += length

    if offset != end or not text or not 0 < text[0] < text[1] <= len(binary):
        raise ValueError('could not locate the Mach-O code section')
    name = install_name.encode('ascii') + b'\0'
    length = (24 + len(name) + 7) & ~7
    if end + length > first_data or any(binary[end:end + length]):
        raise ValueError('Mach-O header has no room for the local library load command')
    # LC_LOAD_DYLIB, name offset, timestamp, current version, compatibility version.
    command = struct.pack('<6I', 0xc, length, 24, 0, 0x10000, 0x10000)
    binary[end:end + length] = (command + name).ljust(length, b'\0')
    struct.pack_into('<II', binary, 16, count + 1, size + length)
    return text


# Vnode dispatch in FileScanDeletionConcurrentTask.performWithBuffer:.
# Match the surrounding opcodes and decode relative branch targets so a rebuild
# may move the routine without invalidating the match. Leave unfamiliar code alone.
X86_DISPATCH = re.compile(
    rb'\x8b\x85.{4}(\x83\xf8\x05\x74(.)(?:\x83\xf8\x02)(\x74.|\x0f\x84.{4})'
    rb'\x83\xf8\x01\x0f\x85(.{4}))\x48\x8b\x3d', re.DOTALL)


def x86_fifo_sites(code):
    for match in X86_DISPATCH.finditer(code):
        start, end = match.span(1)
        directory_jump = match[3]
        directory_end = start + 8 + len(directory_jump)
        directory = directory_end + int.from_bytes(
            directory_jump[1 if len(directory_jump) == 2 else 2:], 'little', signed=True)
        skip = end + int.from_bytes(match[4], 'little', signed=True)
        if (start + 5 + int.from_bytes(match[2], 'little', signed=True) != end
                or not end < directory < skip < len(code)
                or code[directory:directory + 3] != b'\x48\x85\xdb'
                or code[skip:skip + 2] != b'\x4c\x8b'):
            continue
        # VNON (0) has already been rejected. Keep VREG (1) and VDIR (2)
        # on their original branches. OR with 2 maps VLNK (5) and VFIFO (7)
        # to 7, so both can fall through to the existing file branch.
        opcode = directory_jump[:1 if len(directory_jump) == 2 else 2]
        displacement = (directory - directory_end + 3).to_bytes(len(directory_jump) - len(opcode),
                                                                'little', signed=True)
        replacement = (b'\x83\xf8\x02\x72' + bytes([end - start - 5]) + opcode + displacement
                       + b'\x83\xc8\x02\x83\xf8\x07\x0f\x85' + match[4])
        yield start, replacement


def arm_branch_delta(word):
    offset = (word >> 5) & 0x7ffff
    return (offset - 0x80000 if offset & 0x40000 else offset) * 4


def arm_fifo_sites(code):
    load_type = bytes.fromhex('e8 d3 40 b9')  # ldr w8, [sp, #0xd0]
    branch_mask = 0xff00001f
    for match in re.finditer(re.escape(load_type), code):
        start = match.end()
        if start % 4 or start + 32 > len(code):
            continue
        cmp_link, eq_file, cmp_dir, eq_dir, cmp_reg, ne_skip = struct.unpack_from('<6I', code, start)
        if ((cmp_link, cmp_dir, cmp_reg) != (0x7100151f, 0x7100091f, 0x7100051f)
                or eq_file & branch_mask != 0x54000000 or arm_branch_delta(eq_file) != 20
                or eq_dir & branch_mask != 0x54000000 or ne_skip & branch_mask != 0x54000001):
            continue
        directory = start + 12 + arm_branch_delta(eq_dir)
        skip = start + 20 + arm_branch_delta(ne_skip)
        if (not start + 24 < directory < skip <= len(code) - 4
                or code[directory:directory + 4] != bytes.fromhex('f5 03 16 aa')
                or code[skip:skip + 4] != bytes.fromhex('e0 03 18 aa')):
            continue
        # Compare VDIR and branch, then test VREG or (type | 2) == VFIFO.
        # CCMP leaves Z set for VREG and computes the comparison otherwise.
        yield start, struct.pack('<6I', cmp_dir, eq_dir + (2 << 5), cmp_reg,
                                 0x321f0108, 0x7a471904, ne_skip)


def patch_fifo(binary, text, architecture):
    start, end = text
    find_sites = {'arm64': arm_fifo_sites, 'x86_64': x86_fifo_sites}[architecture]
    sites = list(find_sites(binary[start:end]))
    if len(sites) != 1:
        return False
    offset, replacement = sites[0]
    offset += start
    binary[offset:offset + len(replacement)] = replacement
    return True


PLIST_SPAN = re.compile(rb'<\?xml[\s\S]*?</plist>')


def rebalance_span(span, replacements):
    """Swap text inside one embedded XML plist, then pad back to the old size.

    Embedded plist sections have fixed sizes. Shortened values are padded
    with whitespace before the closing tag, which plist parsers ignore.
    Anything that would need to grow is refused.
    """
    changed = span
    for old, new in replacements:
        if old not in changed:
            continue
        if len(new) > len(old):
            raise ValueError('replacement does not fit the embedded plist')
        changed = changed.replace(old, new)
    if changed == span:
        return span, False
    close = b'</plist>'
    slack = len(span) - len(changed)
    return changed[:-len(close)] + b' ' * slack + close, True


def repack_helper(binary, stock_label, custom_label, stock_rule, client_rule,
                  stock_app_id, app_id):
    """Retarget a vendor privileged helper for the local build, in place.

    The helper's launchd job and its client authorization live in XML plists
    embedded in each Mach-O slice. The label is swapped at equal length
    everywhere in the binary (it also appears as code strings for the install
    path and XPC service name). The client requirement and the associated
    bundle identifier are replaced inside their plists, and each changed span
    is padded back to its original size.

    Returns the new bytes and a dict of replacement counts.
    """
    if len(stock_label) != len(custom_label):
        raise ValueError('the custom label must have the same length as the original')
    binary = binary.replace(stock_label, custom_label)
    replacements = [
        (stock_rule, client_rule),
        (b'<string>' + stock_app_id + b'</string>', b'<string>' + app_id + b'</string>'),
    ]
    result = bytearray()
    counts = [0, 0]
    padded = 0
    position = 0
    for match in PLIST_SPAN.finditer(binary):
        span = match.group(0)
        for index, (old, _) in enumerate(replacements):
            counts[index] += span.count(old)
        new_span, changed = rebalance_span(span, replacements)
        if changed:
            if not (b'SMAuthorizedClients' in new_span
                    or b'AssociatedBundleIdentifiers' in new_span):
                raise ValueError('unexpected embedded plist changed size')
            padded += 1
        result += binary[position:match.start()] + new_span
        position = match.end()
    result += binary[position:]
    return bytes(result), {'client_rules': counts[0], 'associated_ids': counts[1],
                           'padded_spans': padded}
