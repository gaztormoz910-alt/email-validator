# -*- coding: utf-8 -*-
"""In-place overlay-preserving PE/ZIP/filetime metadata sanitizer & verifier for MailFact."""
import argparse
import os
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SYNTHETIC_TIMESTAMP = 0x12CEA600
EPOCH_MTIME = 315532800  # 1980-01-01 00:00:00 UTC
ZIP_DT = (1980, 1, 1, 0, 0, 0)


def _iter_rsrc_structs(rsrc_dir, seen=None):
    if seen is None:
        seen = set()
    if rsrc_dir is None:
        return
    st = getattr(rsrc_dir, "struct", None)
    if st is not None:
        off = st.get_file_offset()
        if off in seen:
            return
        seen.add(off)
        yield st
    for entry in getattr(rsrc_dir, "entries", []) or []:
        sub = getattr(entry, "directory", None)
        if sub is not None:
            yield from _iter_rsrc_structs(sub, seen)


def _pe_stamp_offsets(pe):
    offsets = [("COFF", pe.FILE_HEADER.get_file_offset() + 4, pe.FILE_HEADER.TimeDateStamp)]
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        offsets.append(("DEBUG", dbg.struct.get_file_offset() + 4, dbg.struct.TimeDateStamp))
    for attr in (
        "DIRECTORY_ENTRY_EXPORT",
        "DIRECTORY_ENTRY_LOAD_CONFIG",
        "DIRECTORY_ENTRY_BOUND_IMPORT",
        "DIRECTORY_ENTRY_DELAY_IMPORT",
    ):
        obj = getattr(pe, attr, None)
        if obj is None:
            continue
        for item in (obj if isinstance(obj, list) else [obj]):
            st = getattr(item, "struct", None)
            if st is not None and hasattr(st, "TimeDateStamp"):
                if attr == "DIRECTORY_ENTRY_EXPORT" or st.TimeDateStamp not in (0, 0xFFFFFFFF):
                    offsets.append((attr, st.get_file_offset() + 4, st.TimeDateStamp))
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        st = getattr(imp, "struct", None)
        if st is not None and st.TimeDateStamp not in (0, 0xFFFFFFFF):
            offsets.append(("IMPORT", st.get_file_offset() + 4, st.TimeDateStamp))
    for st in _iter_rsrc_structs(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)):
        offsets.append(("RESOURCE", st.get_file_offset() + 4, st.TimeDateStamp))
    return offsets


def remove_ads(path):
    if sys.platform == "win32":
        import ctypes
        zone = f"{path}:Zone.Identifier"
        if os.path.exists(zone):
            try:
                ctypes.windll.kernel32.DeleteFileW(zone)
            except Exception:
                pass


def set_file_times(path, epoch=EPOCH_MTIME):
    remove_ads(path)
    os.utime(path, (epoch, epoch))
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        FILE_WRITE_ATTRIBUTES = 0x0100
        FILE_SHARE_ALL = 0x07
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class FILETIME(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        k.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        k.CreateFileW.restype = wintypes.HANDLE
        k.SetFileTime.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
        ]
        k.SetFileTime.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

        ticks = (epoch + 11644473600) * 10 ** 7
        ft = FILETIME(ticks & 0xFFFFFFFF, ticks >> 32)
        h = k.CreateFileW(str(path), FILE_WRITE_ATTRIBUTES, FILE_SHARE_ALL, None,
                          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
        if h and h != INVALID_HANDLE_VALUE:
            try:
                k.SetFileTime(h, ctypes.byref(ft), ctypes.byref(ft), ctypes.byref(ft))
            finally:
                k.CloseHandle(h)


def sanitize_zip(path):
    with zipfile.ZipFile(path, "r") as z:
        clean_already = (
            z.comment == b""
            and all(
                i.date_time == ZIP_DT and not i.extra and not i.comment and i.create_system == 0
                for i in z.infolist()
            )
        )
        if clean_already:
            return False
        items = [(i, z.read(i.filename)) for i in z.infolist()]
    tmp = f"{path}.clean.tmp"
    with zipfile.ZipFile(tmp, "w") as z:
        z.comment = b""
        for info, data in items:
            ni = zipfile.ZipInfo(info.filename, ZIP_DT)
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            ni.internal_attr = info.internal_attr
            ni.create_system = 0
            ni.extra = b""
            ni.comment = b""
            z.writestr(ni, data)
    os.replace(tmp, path)
    return True


def sanitize_pe(path, timestamp=SYNTHETIC_TIMESTAMP):
    import pefile
    if not os.path.exists(path):
        print(f"File not found: {path}", file=sys.stderr)
        return False

    with open(path, "rb") as f:
        raw = f.read()
    initial_len = len(raw)
    data = bytearray(raw)
    pe = pefile.PE(data=raw, fast_load=False)

    changed = 0
    for _kind, off, old_val in _pe_stamp_offsets(pe):
        if old_val != timestamp:
            struct.pack_into("<I", data, off, timestamp)
            changed += 1

    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        entry = getattr(dbg, "entry", None)
        if entry is not None and hasattr(entry, "PdbFileName"):
            pdb_bytes = entry.PdbFileName
            if b"\\" in pdb_bytes or b"/" in pdb_bytes:
                clean_name = Path(pdb_bytes.decode("utf-8", errors="ignore").rstrip("\x00")).name
                new_pdb = clean_name.encode("utf-8") + b"\x00"
                raw_off = dbg.struct.PointerToRawData
                if raw_off > 0 and raw_off + 24 + len(pdb_bytes) <= len(data):
                    old_slice = data[raw_off + 24 : raw_off + 24 + len(pdb_bytes)]
                    if pdb_bytes.rstrip(b"\x00") in old_slice:
                        padded = new_pdb.ljust(len(pdb_bytes), b"\x00")[: len(pdb_bytes)]
                        data[raw_off + 24 : raw_off + 24 + len(pdb_bytes)] = padded
                        changed += 1

    cs_off = pe.OPTIONAL_HEADER.get_file_offset() + 64
    pe.close()

    struct.pack_into("<I", data, cs_off, 0)
    pe_recalc = pefile.PE(data=bytes(data), fast_load=True)
    new_checksum = pe_recalc.generate_checksum()
    pe_recalc.close()
    struct.pack_into("<I", data, cs_off, new_checksum)

    assert len(data) == initial_len, "Длина файла изменилась, оверлей поврежден!"

    if bytes(data) != raw:
        tmp = f"{path}.clean.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)

    set_file_times(path, EPOCH_MTIME)
    print(f"[OK] {path}: обновлено {changed} полей -> {hex(timestamp)}, CheckSum -> {hex(new_checksum)}")
    return True


def verify_pe(path, timestamp=SYNTHETIC_TIMESTAMP, verify_times=False, epoch=EPOCH_MTIME):
    import pefile
    if not os.path.isfile(path):
        print(f"[FAIL] файл не найден: {path}", file=sys.stderr)
        return False
    bad = []
    with open(path, "rb") as f:
        raw = f.read()
    pe = pefile.PE(data=raw, fast_load=False)
    for kind, _off, val in _pe_stamp_offsets(pe):
        if val not in (0, timestamp):
            bad.append(f"{kind} TimeDateStamp={hex(val)}")
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        pdb = getattr(getattr(dbg, "entry", None), "PdbFileName", b"")
        if pdb and (b"\\" in pdb.rstrip(b"\x00") or b"/" in pdb.rstrip(b"\x00")):
            bad.append(f"PDB path={pdb.rstrip(b'\\x00').decode('utf-8', 'replace')}")
    if pe.OPTIONAL_HEADER.CheckSum != pe.generate_checksum():
        bad.append("CheckSum mismatch")
    pe.close()
    if os.path.exists(f"{path}:Zone.Identifier"):
        bad.append("Zone.Identifier ADS present")
    if verify_times:
        st = os.stat(path)
        if int(st.st_mtime) != epoch:
            bad.append(f"mtime={int(st.st_mtime)} != {epoch}")
        bt = getattr(st, "st_birthtime", None)
        if bt is not None and int(bt) != epoch:
            bad.append(f"birthtime={int(bt)} != {epoch}")
    if bad:
        print(f"[FAIL] {path}: " + "; ".join(bad[:20]), file=sys.stderr)
        return False
    print(f"[OK] PE verify clean: {path}")
    return True


def sanitize_dir_times(directory, epoch=EPOCH_MTIME):
    """Рекурсивно чистит zip-метаданные и ставит mtime/atime/CreationTime всех файлов и папок на epoch."""
    if not os.path.isdir(directory):
        print(f"Папка не найдена: {directory}", file=sys.stderr)
        return False

    count = 0
    zips = 0
    for root, dirs, files in os.walk(directory, topdown=False):
        for name in files:
            path = os.path.join(root, name)
            if name.lower().endswith(".zip"):
                try:
                    if sanitize_zip(path):
                        zips += 1
                except zipfile.BadZipFile:
                    pass
            set_file_times(path, epoch)
            count += 1
        for name in dirs:
            set_file_times(os.path.join(root, name), epoch)
            count += 1
    set_file_times(directory, epoch)
    count += 1

    print(f"[OK] {directory}: {count} объектов (zip очищено: {zips}) -> mtime/atime/ctime = {epoch} ({hex(epoch)})")
    return True


def verify_dir_times(directory, epoch=EPOCH_MTIME):
    """Проверяет mtime/CreationTime, ADS и метаданные zip во всём дереве."""
    bad = []
    for root, dirs, files in os.walk(directory):
        for name in files + dirs:
            path = os.path.join(root, name)
            rel = os.path.relpath(path, directory)
            try:
                st = os.stat(path)
                mt = int(st.st_mtime)
            except OSError:
                continue
            if mt != epoch:
                bad.append((rel, f"mtime={mt}"))
                continue
            bt = getattr(st, "st_birthtime", None)
            if bt is not None and int(bt) != epoch:
                bad.append((rel, f"ctime={int(bt)}"))
            if os.path.isfile(path) and name.lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(path, "r") as z:
                        if z.comment:
                            bad.append((rel, "zip comment present"))
                        for info in z.infolist():
                            if info.date_time != ZIP_DT or info.extra or info.comment or info.create_system != 0:
                                bad.append((rel, f"zip member {info.filename} dirty metadata"))
                                break
                except zipfile.BadZipFile as e:
                    bad.append((rel, f"bad zip: {e}"))
    if bad:
        print(f"[FAIL] {len(bad)} объектов с неверным временем/метаданными:")
        for path, why in bad[:20]:
            print(f"  {path}: {why} (ожидалось {epoch})")
        return False
    print(f"[OK] все файлы, папки и zip в {directory} имеют время = {epoch}")
    return True


def _find_real_python_exe():
    import pefile
    for c in (getattr(sys, "_base_executable", ""), str(Path(sys.base_prefix) / "python.exe"), sys.executable):
        if c and Path(c).is_file() and Path(c).stat().st_size > 4096:
            try:
                raw = Path(c).read_bytes()
                if raw[:2] == b"MZ":
                    pefile.PE(data=raw, fast_load=True).close()
                    return Path(c)
            except Exception:
                pass
    return None


def run_selftest():
    import pefile
    tmp = tempfile.mkdtemp(prefix="mf_sanitize_selftest_")
    try:
        zpath = os.path.join(tmp, "sample.zip")
        with zipfile.ZipFile(zpath, "w") as z:
            z.comment = b"dirty"
            zi = zipfile.ZipInfo("a.txt", (2025, 6, 1, 12, 0, 0))
            zi.extra = struct.pack("<HHBI", 0x5455, 5, 1, 1700000000)
            zi.comment = b"cmt"
            zi.create_system = 3
            z.writestr(zi, b"ok")
        if not sanitize_zip(zpath):
            print("SELFTEST_FAIL sanitize_zip did not report change", file=sys.stderr)
            return 1
        set_file_times(zpath, EPOCH_MTIME)
        if not verify_dir_times(tmp, EPOCH_MTIME):
            return 1

        base = _find_real_python_exe()
        if base:
            overlay = b"PYI_SENTINEL_" + b"M" * 128
            raw = bytearray(base.read_bytes()) + overlay
            pe = pefile.PE(data=bytes(raw), fast_load=False)
            fh_off = pe.FILE_HEADER.get_file_offset()
            rsrc_offs = [st.get_file_offset() for st in _iter_rsrc_structs(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None))]
            pe.close()
            struct.pack_into("<I", raw, fh_off + 4, 0x67777777)
            for ro in rsrc_offs:
                struct.pack_into("<I", raw, ro + 4, 0x67777777)
            pe_path = os.path.join(tmp, "overlay.exe")
            Path(pe_path).write_bytes(bytes(raw))
            if verify_pe(pe_path):
                print("SELFTEST_FAIL dirty PE passed verify_pe", file=sys.stderr)
                return 1
            if not sanitize_pe(pe_path):
                return 1
            after = Path(pe_path).read_bytes()
            if len(after) != len(raw) or not after.endswith(overlay):
                print("SELFTEST_FAIL PE overlay corrupted", file=sys.stderr)
                return 1
            if not verify_pe(pe_path, verify_times=True):
                return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SANITIZE_SELFTEST_OK")
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Sanitize PE timestamps / directory file times")
    p.add_argument("target", nargs="?", default=r"dist/MailFact/MailFact.exe",
                   help="PE file or directory (with --dir-times)")
    p.add_argument("--dir-times", action="store_true",
                   help="Рекурсивно очистить zip и обнулить mtime/atime/ctime всех файлов")
    p.add_argument("--verify-times", action="store_true",
                   help="Проверить, что все mtime/zip равны epoch")
    p.add_argument("--verify", action="store_true",
                   help="Проверить PE таймстемпы, PDB и CheckSum")
    p.add_argument("--selftest", action="store_true",
                   help="Запустить позитивные и негативные самотесты")
    p.add_argument("--epoch", type=int, default=EPOCH_MTIME,
                   help=f"Unix epoch для файловых времён (default: {EPOCH_MTIME})")
    a = p.parse_args()

    if a.selftest:
        sys.exit(run_selftest())
    if a.verify and a.verify_times and os.path.isdir(a.target):
        ok = verify_dir_times(a.target, a.epoch)
    elif a.verify:
        ok = verify_pe(a.target, verify_times=a.verify_times, epoch=a.epoch)
    elif a.verify_times:
        ok = verify_dir_times(a.target, a.epoch)
    elif a.dir_times:
        ok = sanitize_dir_times(a.target, a.epoch)
    else:
        ok = sanitize_pe(a.target)
    sys.exit(0 if ok else 1)
