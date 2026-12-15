import struct
import unittest

from macho import (add_library, arm_branch_delta, patch_fifo, patch_signature_check,
                   remove_team_identifier_branch, replace_requirement_templates, repack_helper,
                   retarget_helper_client_checks)

LABEL = b'com.daisydiskapp.DaisyDiskStandAlone.AdminHelper'
CUSTOM_LABEL = b'dev.daisydiskapp.DaisyDiskStandAlone.AdminHelper'
RULE = (b'identifier com.daisydiskapp.DaisyDiskStandAlone and '
        b'certificate leaf[subject.CN] = "Vendor CA"')
CLIENT_RULE = b'identifier local.daisydisk.Custom and certificate leaf[subject.CN] = "Local CA"'
APP_ID = b'com.daisydiskapp.DaisyDiskStandAlone'
CUSTOM_APP_ID = b'local.daisydisk.Custom'
FILLER = b'\xde\xad\xbe\xef' * 3


def plist_span(body):
    return (b'<?xml version="1.0"?><plist version="1.0"><dict>' + body
            + b'</dict></plist>')


def helper_image():
    """Two slices, each with an info plist and a launchd plist, like the vendor helper."""
    info = plist_span(
        b'<key>CFBundleIdentifier</key><string>' + LABEL + b'</string>'
        b'<key>SMAuthorizedClients</key><array><string>' + RULE + b'</string></array>')
    launchd = plist_span(
        b'<key>Label</key><string>' + LABEL + b'</string>'
        b'<key>MachServices</key><dict><key>' + LABEL + b'</key><true/></dict>'
        b'<key>AssociatedBundleIdentifiers</key><string>' + APP_ID + b'</string>')
    return info + FILLER + launchd + FILLER + info + FILLER + launchd


def thin_executable(text_start=0x300, body=b'code'):
    """A 64-bit Mach-O header with one segment and a small code section."""
    binary = bytearray(text_start) + bytes(body)
    segment_size = 72 + 80
    struct.pack_into('<8I', binary, 0, 0xFEEDFACF, 0x100000C, 0, 2, 1, segment_size, 0, 0)
    struct.pack_into('<II16sQQQQIIII', binary, 32,
                     0x19, segment_size, b'__TEXT', 0, len(binary), 0, len(binary), 5, 5, 1, 0)
    struct.pack_into('<16s16sQQI', binary, 32 + 72, b'__text', b'__TEXT',
                     text_start, len(body), text_start)
    return binary


def intel_dispatch(near_directory):
    # Place the three original destinations at known locations in a NOP buffer.
    code = bytearray(b'\x90' * 200)
    start, directory, skip = 6, 64, 160
    dir_end = start + (14 if near_directory else 10)
    dir_jump = (b'\x0f\x84' + struct.pack('<i', directory - dir_end) if near_directory
                else b'\x74' + struct.pack('<b', directory - dir_end))
    file = dir_end + 9
    code[:6] = bytes.fromhex('8b 85 00 00 00 00')
    code[start:file] = (b'\x83\xf8\x05\x74' + bytes([file - start - 5]) +
                        b'\x83\xf8\x02' + dir_jump + b'\x83\xf8\x01\x0f\x85' +
                        struct.pack('<i', skip - file))
    code[file:file + 3] = bytes.fromhex('48 8b 3d')
    code[directory:directory + 3] = bytes.fromhex('48 85 db')
    code[skip:skip + 2] = bytes.fromhex('4c 8b')
    return code, start, file, directory, skip


class MachOTests(unittest.TestCase):
    def test_library_uses_only_header_padding(self):
        binary = thin_executable()
        text = add_library(binary, '@executable_path/Test.dylib')
        self.assertEqual(text, (0x300, 0x304))
        self.assertEqual(binary[text[0]:text[1]], b'code')
        count, command_bytes = struct.unpack_from('<II', binary, 16)
        command, length, name_offset = struct.unpack_from('<III', binary, 184)
        self.assertEqual((count, command, command_bytes), (2, 0xC, 152 + length))
        self.assertTrue(binary[184 + name_offset:].startswith(b'@executable_path/Test.dylib\0'))

    def test_library_refuses_to_overwrite_code(self):
        binary = thin_executable(text_start=184)
        original = bytes(binary)
        with self.assertRaisesRegex(ValueError, 'no room'):
            add_library(binary, '@executable_path/Test.dylib')
        self.assertEqual(binary, original)

    def test_intel_patch_preserves_original_branch_destinations(self):
        for near_directory in (False, True):
            with self.subTest(near_directory=near_directory):
                code, start, file, directory, skip = intel_dispatch(near_directory)
                text = (0, len(code))
                self.assertTrue(patch_fifo(code, text, 'x86_64'))
                self.assertEqual(code[start:start + 4], bytes.fromhex('83 f8 02 72'))
                self.assertEqual(start + 5 + code[start + 4], file)
                end = start + (11 if near_directory else 7)
                width = 4 if near_directory else 1
                self.assertEqual(end + int.from_bytes(code[end - width:end], 'little', signed=True),
                                 directory)
                self.assertEqual(file + struct.unpack_from('<i', code, file - 4)[0], skip)
                self.assertFalse(patch_fifo(code, text, 'x86_64'))

    def test_arm_patch_preserves_original_branch_destinations(self):
        code = bytearray(192)
        start, directory, skip = 4, 64, 128

        def branch(pc, target, condition):
            return 0x54000000 | (((target - pc) // 4) << 5) | condition

        struct.pack_into('<7I', code, 0, 0xB940D3E8, 0x7100151F,
                         branch(start + 4, start + 24, 0), 0x7100091F,
                         branch(start + 12, directory, 0), 0x7100051F,
                         branch(start + 20, skip, 1))
        code[directory:directory + 4] = bytes.fromhex('f5 03 16 aa')
        code[skip:skip + 4] = bytes.fromhex('e0 03 18 aa')

        self.assertTrue(patch_fifo(code, (0, len(code)), 'arm64'))
        cmp_dir, eq_dir, cmp_file, orr, ccmp, ne_skip = struct.unpack_from('<6I', code, start)
        self.assertEqual((cmp_dir, cmp_file, orr, ccmp), (0x7100091F, 0x7100051F, 0x321F0108, 0x7A471904))
        self.assertEqual(start + 4 + arm_branch_delta(eq_dir), directory)
        self.assertEqual(start + 20 + arm_branch_delta(ne_skip), skip)

    def test_unknown_or_ambiguous_dispatch_stays_intact(self):
        fixture, *_ = intel_dispatch(False)
        for code in (bytearray(200), fixture + fixture):
            original = bytes(code)
            self.assertFalse(patch_fifo(code, (0, len(code)), 'x86_64'))
            self.assertEqual(code, original)


class HelperRepackTests(unittest.TestCase):
    def test_repack_preserves_size_and_retargets_everything(self):
        import plistlib
        import re

        image = helper_image()
        patched, counts = repack_helper(bytearray(image), LABEL, CUSTOM_LABEL, RULE,
                                        CLIENT_RULE, APP_ID, CUSTOM_APP_ID)
        self.assertEqual(len(patched), len(image))
        self.assertEqual(counts, {'client_rules': 2, 'associated_ids': 2, 'padded_spans': 4})
        self.assertNotIn(LABEL, patched)
        self.assertEqual(patched.count(CUSTOM_LABEL), image.count(LABEL))
        spans = re.findall(rb'<\?xml[\s\S]*?</plist>', patched)
        self.assertEqual(len(spans), 4)
        for span in spans:
            plist = plistlib.loads(span)
            if 'SMAuthorizedClients' in plist:
                self.assertEqual(plist['SMAuthorizedClients'], [CLIENT_RULE.decode()])
                self.assertEqual(plist.get('CFBundleIdentifier'), CUSTOM_LABEL.decode())
            else:
                self.assertEqual(plist.get('AssociatedBundleIdentifiers'), CUSTOM_APP_ID.decode())
                self.assertEqual(plist.get('Label'), CUSTOM_LABEL.decode())
                self.assertEqual(plist.get('MachServices'), {CUSTOM_LABEL.decode(): True})

    def test_repack_refuses_growth(self):
        long_rule = RULE + b' and something much longer that cannot fit'
        with self.assertRaisesRegex(ValueError, 'does not fit'):
            repack_helper(bytearray(helper_image()), LABEL, CUSTOM_LABEL, RULE,
                          long_rule, APP_ID, CUSTOM_APP_ID)

    def test_repack_refuses_different_label_length(self):
        with self.assertRaisesRegex(ValueError, 'same length'):
            repack_helper(bytearray(helper_image()), LABEL, b'short', RULE, CLIENT_RULE,
                          APP_ID, CUSTOM_APP_ID)


def arm_word(offset, target_offset):
    """A bl word at offset branching to target_offset (vmaddr equals file offset)."""
    delta = (target_offset - offset) // 4
    return struct.pack('<I', 0x94000000 | (delta & 0x03FFFFFF))


def arm_tbz(offset, target_offset):
    delta = (target_offset - offset) // 4
    return struct.pack('<I', 0x36000000 | ((delta & 0x3FFF) << 5))


NOP = struct.pack('<I', 0xD503201F)


class SignatureCheckTests(unittest.TestCase):
    def test_arm_check_branch_is_removed(self):
        body = bytearray(56)
        body[0:4] = arm_tbz(0, 24)          # the check result branch
        body[24:28] = arm_word(24, 28)      # bl into the fatal stub
        stub = (struct.pack('<2I', 0xA9BF7BFD, 0x910003FD)
                + struct.pack('<2I', 0x90000000, 0x91000000)
                + arm_word(44, 48)          # bl NSLog
                + struct.pack('<I', 0x52800020)
                + arm_word(52, 56))         # bl exit
        body[28:28 + len(stub)] = stub
        binary = thin_executable(body=bytes(body))
        text = (0x300, 0x300 + len(body))
        self.assertTrue(patch_signature_check(binary, text, 'arm64'))
        self.assertEqual(binary[0x300:0x304], NOP)
        self.assertEqual(binary[0x300 + 24:0x300 + 28], body[24:28])

    def test_intel_check_branch_is_removed(self):
        body = bytearray(56)
        body[0:5] = b'\xe8\x01\x00\x00\x00'          # callq check
        body[5:7] = b'\x84\xc0'                      # test %al, %al
        body[7:13] = b'\x0f\x84' + struct.pack('<i', 7)  # je -> 20
        body[20:25] = b'\xe8\x05\x00\x00\x00'        # callq into the stub
        stub = (b'\x55\x48\x89\xe5\x48\x8d\x3d\x00\x00\x00\x00\x31\xc0'
                b'\xe8\x00\x00\x00\x00\x6a\x01\x5f\xe8\x00\x00\x00\x00')
        body[30:30 + len(stub)] = stub
        binary = thin_executable(body=bytes(body))
        text = (0x300, 0x300 + len(body))
        self.assertTrue(patch_signature_check(binary, text, 'x86_64'))
        self.assertEqual(binary[0x300 + 7:0x300 + 13], b'\x90' * 6)
        self.assertEqual(binary[0x300:0x300 + 7], body[0:7])

    def test_unfamiliar_layout_is_left_alone(self):
        for architecture in ('arm64', 'x86_64'):
            with self.subTest(architecture=architecture):
                binary = thin_executable(body=b'\x00' * 64)
                text = (0x300, 0x340)
                original = bytes(binary)
                self.assertFalse(patch_signature_check(binary, text, architecture))
                self.assertEqual(binary, original)


TEMPLATE_A = ('anchor apple generic and identifier "%@" and certificate 1[field.1.2.840.113635.100.6.2.1]'
              ' /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */')
TEMPLATE_B = ('anchor apple generic and identifier "%@" and certificate 1[field.1.2.840.113635.100.6.2.6]'
              ' /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */'
              ' and certificate leaf[subject.OU] = "%@"')
GATE_STOCK_ID = 'com.daisydiskapp.DaisyDiskStandAlone'
GATE_MAS_ID = 'com.daisydiskapp.DaisyDisk'
GATE_CUSTOM_ID = 'local.daisydisk.Custom'
NEW_REQUIREMENT = 'identifier "local.daisydisk.Custom" and certificate leaf[subject.CN] = "Local CA"'


def gate_fixture(chained=False):
    """A thin Mach-O-like fixture with the two identifier constants and
    their CFString structs, followed by the arm64 and intel team branches."""
    body = bytearray()
    body += TEMPLATE_A.encode()
    body += TEMPLATE_B.encode()
    stock = len(body)
    body += GATE_STOCK_ID.encode() + b'\x00'
    mas = len(body)
    body += GATE_MAS_ID.encode() + b'\x00'
    for offset, length in ((stock, len(GATE_STOCK_ID)), (mas, len(GATE_MAS_ID))):
        va = 0x300 + offset  # thin_executable vmaddr is 0, body starts at 0x300
        encoded = (0x2000000000000000 | (va & 0xFFFFFFFFF)) if chained else va
        body += struct.pack('<QQQ', 0x7C8, encoded, length)
    while len(body) % 4:
        body += b'\x00'
    body += struct.pack('<4I', 0xAA0003FB, 0xAA1A03E2, 0x94000000, 0x34000000)  # arm64 team branch
    body += b'\x00' * 4
    body += b'\x4c\x89\xf2\xff\xd3\x84\xc0\x74\x41'                 # intel team branch
    return bytes(thin_executable(body=bytes(body)))


class HelperGateTests(unittest.TestCase):
    def test_client_checks_are_retargeted(self):
        for chained in (False, True):
            with self.subTest(chained=chained):
                fixture = gate_fixture(chained)
                patched, counts = retarget_helper_client_checks(
                    bytearray(fixture), [TEMPLATE_A.encode(), TEMPLATE_B.encode()],
                    NEW_REQUIREMENT.encode(), [GATE_STOCK_ID.encode(), GATE_MAS_ID.encode()],
                    GATE_CUSTOM_ID.encode())
                self.assertEqual(counts, {'template_0': 1, 'template_1': 1,
                                          'client_id_' + GATE_STOCK_ID: 1,
                                          'client_id_' + GATE_MAS_ID: 1,
                                          'cfstring_length_' + GATE_STOCK_ID: 1,
                                          'cfstring_length_' + GATE_MAS_ID: 1,
                                          'team_branches_removed': 2})
                for template in (TEMPLATE_A, TEMPLATE_B):
                    start = fixture.index(template.encode())
                    expected = NEW_REQUIREMENT.encode() + b' ' * (len(template) - len(NEW_REQUIREMENT))
                    self.assertEqual(patched[start:start + len(template)], expected)
                self.assertNotIn(GATE_STOCK_ID.encode(), patched)
                self.assertIn(GATE_CUSTOM_ID.encode() + b'\x00' + b'\x00' * 14, patched)
                # CFString lengths now match the replacement identifier
                flag = struct.pack('<Q', 0x7C8)
                structs = [i for i in range(len(fixture)) if fixture.startswith(flag, i)]
                self.assertEqual(len(structs), 2)
                for start in structs:
                    self.assertEqual(struct.unpack_from('<Q', patched, start + 16)[0],
                                     len(GATE_CUSTOM_ID))
                arm_site = fixture.index(struct.pack('<2I', 0xAA1A03E2, 0x94000000))
                self.assertEqual(struct.unpack_from('<I', patched, arm_site + 8)[0], 0xD503201F)
                x86_site = fixture.index(b'\x4c\x89\xf2\xff\xd3\x84\xc0\x74')
                self.assertEqual(patched[x86_site + 7:x86_site + 9], b'\x90' * 2)
    def test_gate_refuses_missing_or_ambiguous_layouts(self):
        with self.assertRaisesRegex(ValueError, 'not found'):
            retarget_helper_client_checks(bytearray(b''), [TEMPLATE_A.encode()],
                                          NEW_REQUIREMENT.encode(),
                                          [GATE_STOCK_ID.encode()], GATE_CUSTOM_ID.encode())
        doubled = bytearray(gate_fixture())
        doubled += struct.pack('<4I', 0xAA0003FB, 0xAA1A03E2, 0x94000000, 0x34000000)
        with self.assertRaisesRegex(ValueError, 'arm64 team-identifier'):
            retarget_helper_client_checks(doubled, [TEMPLATE_A.encode(), TEMPLATE_B.encode()],
                                          NEW_REQUIREMENT.encode(),
                                          [GATE_STOCK_ID.encode(), GATE_MAS_ID.encode()],
                                          GATE_CUSTOM_ID.encode())

    def test_gate_refuses_long_replacement(self):
        long_requirement = NEW_REQUIREMENT + ' and ' + 'x' * 200
        with self.assertRaisesRegex(ValueError, 'does not fit'):
            retarget_helper_client_checks(bytearray(gate_fixture()),
                                          [TEMPLATE_A.encode(), TEMPLATE_B.encode()],
                                          long_requirement.encode(),
                                          [GATE_STOCK_ID.encode(), GATE_MAS_ID.encode()],
                                          GATE_CUSTOM_ID.encode())


class AppGateTests(unittest.TestCase):
    def test_app_templates_keep_placeholder_and_team_branch_is_removed(self):
        app_requirement = 'identifier "%@" and certificate leaf[subject.CN] = "Local CA"'
        body = bytearray(b'junk')
        body += TEMPLATE_A.encode()
        body += TEMPLATE_B.encode()
        while len(body) % 4:
            body += b'\x00'
        body += struct.pack('<4I', 0xAA0003FB, 0xAA1A03E2, 0x94000000, 0x34000000)
        binary, counts = replace_requirement_templates(
            bytes(body), [TEMPLATE_A.encode(), TEMPLATE_B.encode()], app_requirement.encode())
        self.assertEqual(counts, {'template_0': 1, 'template_1': 1})
        for template in (TEMPLATE_A, TEMPLATE_B):
            start = body.index(template.encode())
            expected = app_requirement.encode() + b' ' * (len(template) - len(app_requirement))
            self.assertEqual(binary[start:start + len(template)], expected)
        check = bytearray(binary)
        self.assertEqual(remove_team_identifier_branch(check, 'arm64'), 1)
        self.assertEqual(struct.unpack_from('<I', check, len(body) - 4)[0], 0xD503201F)

    def test_intel_team_branch_is_removed(self):
        body = bytearray(b'junk')
        body += b'\x4c\x89\xf2\xff\xd3\x84\xc0\x74' + b'\x41'
        self.assertEqual(remove_team_identifier_branch(body, 'x86_64'), 1)
        self.assertEqual(body[11:13], b'\x90\x90')

    def test_wrong_architecture_finds_nothing(self):
        body = bytearray(b'junk')
        body += b'\x4c\x89\xf2\xff\xd3\x84\xc0\x74\x41'
        with self.assertRaisesRegex(ValueError, 'arm64 team-identifier'):
            remove_team_identifier_branch(body, 'arm64')
        arm_body = bytearray(b'junk')
        arm_body += struct.pack('<4I', 0xAA0003FB, 0xAA1A03E2, 0x94000000, 0x34000000)
        with self.assertRaisesRegex(ValueError, 'intel team-identifier'):
            remove_team_identifier_branch(arm_body, 'x86_64')


if __name__ == '__main__':
    unittest.main()
