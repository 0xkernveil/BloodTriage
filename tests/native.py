"""Small non-runnable format fixtures with independently placed headers and tables."""
import struct


def elf(*, text=b"\x90" * 4096, symbol="puts", stack=6, flags=6, section=b".text"):
    names = b"\0.shstrtab\0" + section + b"\0.dynsym\0.dynstr\0"
    strings = b"\0" + symbol.encode() + b"\0"
    symtab = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    data = bytearray(512 + len(text))
    data[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 3, 62, 1, 0x4000, 64, 128, 0, 64, 56, 1, 64, 5, 1)
    struct.pack_into("<IIQQQQQQ", data, 64, 0x6474E551, stack, 0, 0, 0, 0, 0, 16)
    data[512:] = text
    for i, (name, ty, fl, raw) in enumerate([
        (b".shstrtab", 3, 0, names), (section, 1, flags, text),
        (b".dynsym", 11, 2, symtab), (b".dynstr", 3, 2, strings)
    ], start=1):
        offset = 512 if i == 2 else len(data)
        struct.pack_into("<IIQQQQIIQQ", data, 128 + i * 64, names.index(name), ty, fl, 0,
                         offset, len(raw), 4 if i == 3 else 0, 0, 1, 24 if i == 3 else 0)
        if i != 2:
            data.extend(raw)
    return bytes(data)


def pe(*, plus=True, write=False, symbol="GetProcAddress"):
    b = bytearray(0x600)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 60, 128)
    b[128:132] = b"PE\0\0"
    opt = 152
    size = 240 if plus else 224
    struct.pack_into("<HHIIIHH", b, 132, 0x8664 if plus else 0x14C, 1, 0, 0, 0, size, 2)
    struct.pack_into("<H", b, opt, 0x20B if plus else 0x10B)
    struct.pack_into("<I", b, opt + 16, 0x1000)
    struct.pack_into("<II", b, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", b, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", b, opt + 70, 0x140)
    dirs = opt + (112 if plus else 96)
    struct.pack_into("<I", b, dirs - 4, 16)
    struct.pack_into("<II", b, dirs + 8, 0x1100, 40)
    struct.pack_into("<8sIIIIIIHHI", b, opt + size, b".text", 0x400, 0x1000,
                     0x400, 0x200, 0, 0, 0, 0, 0xE0000020 if write else 0x60000020)
    struct.pack_into("<IIIII", b, 0x300, 0x1140, 0, 0, 0x1180, 0x1140)
    struct.pack_into("<QQ" if plus else "<II", b, 0x340, 0x11a0, (1 << (63 if plus else 31)) | 42)
    b[0x380:0x38d] = b"KERNEL32.dll\0"
    b[0x3a2:0x3a2 + len(symbol)] = symbol.encode()
    return bytes(b)


def mach(cpu=0x100000C, sub=0):
    return struct.pack("<8I", 0xfeedfacf, cpu, sub, 2, 0, 0, 0x200000, 0)


def universal(*, overlap=False):
    data = bytearray(128)
    struct.pack_into(">II", data, 0, 0xcafebabe, 2)
    struct.pack_into(">5I", data, 8, 0x1000007, 3, 64, 32, 5)
    struct.pack_into(">5I", data, 28, 0x100000C, 0, 64 if overlap else 96, 32, 5)
    data[64:96] = mach(0x1000007, 3)
    data[96:] = mach()
    return bytes(data)
