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
        # Route VDIR to the directory branch and every other vnode type
        # (VREG, VLNK, VFIFO, VSOCK, ...) to the existing file branch. The
        # vendor switch sent anything except VREG/VLNK/VFIFO to the skip
        # branch, which left sockets and other special files behind so their
        # parent directories could not be removed.
        displacement = directory - (start + 5)  # je rel8 at start+3, next ip start+5
        if not -128 <= displacement <= 127:
            continue
        replacement = (b'\x83\xf8\x02' + bytes([0x74, displacement & 0xFF])
                       + b'\x90' * (end - start - 5))
        if len(replacement) != end - start:
            continue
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
        # Route VDIR to the directory branch and every other vnode type
        # (VREG, VLNK, VFIFO, VSOCK, ...) to the existing file branch.
        if (directory - (start + 4)) % 4:
            continue
        displacement = ((directory - (start + 4)) // 4) & 0x7FFFF
        beq_directory = 0x54000000 | (displacement << 5)
        yield start, struct.pack('<6I', cmp_dir, beq_directory,
                                 0xD503201F, 0xD503201F, 0xD503201F, 0xD503201F)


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


def image_base(binary):
    """The virtual address the executable maps at (__TEXT vmaddr minus file offset)."""
    count, = struct.unpack_from('<I', binary, 16)
    offset = 32
    for _ in range(count):
        kind, length = struct.unpack_from('<II', binary, offset)
        if kind == 0x19:
            segment = bytes(binary[offset + 8:offset + 24]).rstrip(b'\x00')
            if segment == b'__TEXT':
                vmaddr, _, fileoff, _ = struct.unpack_from('<QQQQ', binary, offset + 24)
                return vmaddr - fileoff
        offset += length
    raise ValueError('no __TEXT segment')


def patch_signature_check(binary, text, architecture):
    """Neutralize the vendor's startup self-signature check.

    main() validates the app against Apple-anchored requirements no local
    build can satisfy, logs "Invalid code signature", and exits before
    AppKit starts. The fatal path is one conditional branch into one
    NSLog+exit(1) stub. Locate that stub, the one branch into it, and
    remove the branch so startup continues regardless of the result.
    Returns True when the expected layout was found and patched.
    """
    start, end = text
    base = image_base(binary)
    if architecture == 'arm64':
        # stp x29,x30,[sp,#-16]!; mov x29,sp; adrp x0,...; add x0,x0,#...;
        # bl _NSLog; mov w0,#1; bl _exit
        stubs = []
        offset = start
        while offset + 28 <= end:
            words = struct.unpack_from('<7I', binary, offset)
            if (words[0] == 0xA9BF7BFD and words[1] == 0x910003FD
                    and (words[2] & 0x9F00001F) == 0x90000000
                    and (words[3] & 0xFFC003FF) == 0x91000000
                    and (words[4] & 0xFC000000) == 0x94000000
                    and words[5] == 0x52800020
                    and (words[6] & 0xFC000000) == 0x94000000):
                stubs.append(offset)
            offset += 4
        if len(stubs) != 1:
            return False
        stub = base + stubs[0]
        sites = []
        branches = []
        offset = start
        while offset + 4 <= end:
            word, = struct.unpack_from('<I', binary, offset)
            if (word & 0xFC000000) == 0x94000000:
                imm = word & 0x03FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                if base + offset + imm * 4 == stub:
                    sites.append(offset)
            # tbz w0, #0, <target>: the check result bit deciding startup.
            if ((word & 0xFF000000) == 0x36000000 and (word & 0x00F8001F) == 0):
                imm14 = (word >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                branches.append((offset, base + offset + imm14 * 4))
            offset += 4
        # The stub is reached by a bl from the fatal path, which the check's
        # tbz targets from far earlier in main().
        if len(sites) != 1:
            return False
        site = base + sites[0]
        fatal = [offset for offset, target in branches if target == site]
        if len(fatal) != 1:
            return False
        struct.pack_into('<I', binary, fatal[0], 0xD503201F)  # nop
        return True
    # pushq %rbp; mov %rsp,%rbp; lea <string>(%rip),%rdi; xor %eax,%eax;
    # call _NSLog; push $1; pop %rdi; call _exit
    pattern = re.compile(rb'\x55\x48\x89\xe5\x48\x8d\x3d.{4}\x31\xc0\xe8.{4}\x6a\x01\x5f\xe8',
                         re.DOTALL)
    stubs = [match.start() for match in pattern.finditer(bytes(binary), start, end)]
    if len(stubs) != 1:
        return False
    stub = base + stubs[0]
    sites = []
    branches = []
    offset = start
    while offset + 6 <= end:
        if binary[offset] == 0xE8:
            displacement, = struct.unpack_from('<i', binary, offset + 1)
            if base + offset + 5 + displacement == stub:
                sites.append(offset)
        if bytes(binary[offset:offset + 2]) == b'\x0f\x84':  # je rel32
            displacement, = struct.unpack_from('<i', binary, offset + 2)
            target = base + offset + 6 + displacement
            if (bytes(binary[offset - 2:offset]) == b'\x84\xc0'  # test %al, %al
                    and binary[offset - 7] == 0xE8):  # callq check
                branches.append((offset, target))
        offset += 1
    # The stub is reached by a call from the fatal path, which the check's
    # je targets from far earlier in main().
    if len(sites) != 1:
        return False
    site = base + sites[0]
    fatal = [offset for offset, target in branches if target == site]
    if len(fatal) != 1:
        return False
    binary[fatal[0]:fatal[0] + 6] = b'\x90' * 6
    return True


def _slices(binary):
    """(file_offset, size, image_base) for each slice of a fat or thin binary."""
    magic, = struct.unpack_from('>I', binary, 0)
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        count, = struct.unpack_from('>I', binary, 4)
        entry = 32 if magic == 0xCAFEBABF else 20
        fmt = '>IIQQII' if magic == 0xCAFEBABF else '>IIIII'
        result = []
        for index in range(count):
            fields = struct.unpack_from(fmt, binary, 8 + index * entry)
            offset, size = fields[2], fields[3]
            result.append((offset, size, image_base(binary[offset:offset + size])))
        return result
    return [(0, len(binary), image_base(binary))]


CFSTRING_FLAGS = 0x7C8  # constant CFString with inline isa-less layout: flags, ptr, length


def _patch_cfstring_length(binary, occurrence, old_length, new_length):
    """Fix the length field of the constant CFString that points at a string.

    The vendor's bundle-identifier constants are __cfstring objects carrying
    a fixed character count. Replacing the bytes with a shorter padded string
    leaves that count at the original value, so the SDK's NSString has
    trailing NUL characters and isEqualToString: against the signed
    identifier fails. x86_64 stores a plain pointer; arm64 stores a chained
    fixup pointer whose low 36 bits are the target (the upper bits are chained
    fixup metadata). Returns the number of CFString structs updated.
    """
    patched = 0
    flags = struct.pack('<Q', CFSTRING_FLAGS)
    for offset, size, base in _slices(binary):
        if not offset <= occurrence < offset + size:
            continue
        va = base + (occurrence - offset)
        link_offset = (va - base) & 0xFFFFFFFFF
        cursor = offset
        while True:
            found = binary.find(flags, cursor, offset + size)
            if found < 0:
                break
            cursor = found + 1
            if found + 24 > offset + size:
                continue
            pointer, length = struct.unpack_from('<QQ', binary, found + 8)
            if length != old_length:
                continue
            # plain pointer, or arm64 chained fixup whose target is an offset
            # from the image base in the low 36 bits
            if pointer == va or (pointer & 0xFFFFFFFFF) == link_offset:
                struct.pack_into('<Q', binary, found + 16, new_length)
                patched += 1
    return patched


def retarget_helper_client_checks(binary, templates, replacement, stock_ids, custom_id):
    """Retarget the helper's runtime client validation at the local build.

    Beyond the SMAuthorizedClients plist (which smd consults at install
    time), the helper validates the connecting app at run time against
    hardcoded Apple-anchored requirement templates plus the client's team
    identifier and bundle identifier, all belonging to the vendor. Rebind
    every check to the local identity: the templates become a constant
    certificate-anchored requirement (whitespace-padded to preserve byte
    lengths), the expected bundle identifiers are rewritten in place along
    with the character count of their CFString constants, and the
    team-identifier branch is removed (a self-signed build has no team id;
    the requirement and bundle-id checks still bind the client). The check
    stays on; it just trusts the local signing identity instead of Software
    Ambience's. Returns the new bytes and a dict of counts.
    """
    binary = bytearray(binary)
    counts = {}
    for index, old in enumerate(templates):
        if len(replacement) > len(old):
            raise ValueError('replacement requirement does not fit the template')
        new = replacement + b' ' * (len(old) - len(replacement))
        count = binary.count(old)
        if count == 0:
            raise ValueError('requirement template not found in the helper')
        binary[:] = bytes(binary).replace(old, new)
        counts[f'template_{index}'] = count
    for old_id in stock_ids:
        old = old_id + b'\0'
        new = custom_id + b'\0' + b'\0' * (len(old) - len(custom_id) - 1)
        occurrences = []
        cursor = 0
        while True:
            found = binary.find(old, cursor)
            if found < 0:
                break
            occurrences.append(found)
            cursor = found + 1
        if not occurrences:
            raise ValueError(f'expected client identifier {old_id!r} not found')
        binary[:] = bytes(binary).replace(old, new)
        fixed = sum(_patch_cfstring_length(binary, found, len(old_id), len(custom_id))
                    for found in occurrences)
        if fixed != len(occurrences):
            raise ValueError(f'expected one CFString per identifier occurrence for '
                             f'{old_id!r}, updated {fixed} of {len(occurrences)}')
        counts[f'client_id_{old_id.decode()}'] = len(occurrences)
        counts[f'cfstring_length_{old_id.decode()}'] = fixed
    counts['team_branches_removed'] = (remove_team_identifier_branch(binary, 'arm64')
                                       + remove_team_identifier_branch(binary, 'x86_64'))
    return bytes(binary), counts


def remove_team_identifier_branch(binary, architecture):
    """Remove the client team-identifier comparison from the SDK validation.

    The licensing SDK's code validation requires the checked code's team
    identifier to equal the configured one. A self-signed build reports no
    team identifier, so the comparison can never pass; the requirement and
    bundle-identifier checks still bind the code to the local identity.
    Returns 1 when the single expected branch was removed.
    """
    if architecture == 'arm64':
        # mov x27, x0; mov x2, x26; bl <isEqualToString stub>; cbz w0, <mismatch>
        # (the [self teamID] result feeding the comparison; a plain enumeration
        # loop shares the tail of this sequence, so the leading mov pins it)
        sites = []
        prefix = struct.pack('<2I', 0xAA0003FB, 0xAA1A03E2)
        for match in re.finditer(re.escape(prefix), binary):
            offset = match.start()
            second, third = struct.unpack_from('<2I', binary, offset + 8)
            if ((second & 0xFC000000) == 0x94000000
                    and (third & 0xFFE0001F) == 0x34000000):
                sites.append(offset)
        if len(sites) != 1:
            raise ValueError(f'expected one arm64 team-identifier branch, found {len(sites)}')
        struct.pack_into('<I', binary, sites[0] + 12, 0xD503201F)  # nop
        return 1
    # mov rdx,r14; callq *%rbx; test %al,%al; je <team-mismatch>
    sites = [match.start() for match in re.finditer(rb'\x4c\x89\xf2\xff\xd3\x84\xc0\x74', bytes(binary))]
    if len(sites) != 1:
        raise ValueError(f'expected one intel team-identifier branch, found {len(sites)}')
    binary[sites[0] + 7:sites[0] + 9] = b'\x90' * 2
    return 1


def replace_requirement_templates(binary, templates, replacement):
    """Rewrite vendor requirement templates in place, whitespace-padded.

    The replacement may keep "%@" placeholders, so one template keeps
    serving both the app's own validation and the helper validation with
    different identifiers. Byte lengths are preserved. Returns the new
    bytes and a dict of replacement counts.
    """
    binary = bytearray(binary)
    counts = {}
    for index, old in enumerate(templates):
        if len(replacement) > len(old):
            raise ValueError('replacement requirement does not fit the template')
        new = replacement + b' ' * (len(old) - len(replacement))
        count = binary.count(old)
        if count == 0:
            raise ValueError('requirement template not found')
        binary[:] = binary.replace(old, new)
        counts[f'template_{index}'] = count
    return bytes(binary), counts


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
