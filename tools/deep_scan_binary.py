# -*- coding: utf-8 -*-
"""Deep zero-trust privacy and metadata scanner for MailFact binaries, PYZ bytecode, ZIPs, and Inno installers."""
import argparse
import datetime
import getpass
import io
import lzma
import marshal
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import zipfile
import zlib
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import pefile
except ImportError:
    pefile = None

EPOCH_1980 = 315532800
ZIP_DT = (1980, 1, 1, 0, 0, 0)
_EPOCHS = {0, EPOCH_1980}
_FILETIME_EPOCH_DIFF = 11644473600

_CI_SAFE_USERS = {
    "runneradmin", "runner", "actions", "vscode", "root",
    "system", "administrator", "defaultuser0", "mailfact", "release-bot", "release-bot@local",
}
_SAFE_UPSTREAM_PATH_USERS = {
    "runneradmin", "runner", "vssadministrator", "containeradministrator", "actions", "user",
}
_VENDOR_PATH_SKIP_EXT = {".dll", ".pyd", ".so"}
_VENDOR_INTERNAL_PREFIXES = (
    "webview/", "clr_loader/", "cryptography/", "bcrypt/", "pythonnet/",
    "certifi/", "setuptools/", "spacy/", "thinc/", "en_core_web_sm/",
    "blis/", "srsly/", "preshed/", "cymem/", "murmurhash/", "names_dataset/",
    "gender_guesser/", "wordsegment/", "langcodes/", "pip/", "pkg_resources/",
    "wheel/", "idna/", "charset_normalizer/", "urllib3/", "requests/",
    "curl_cffi/", "lxml/", "playwright/", "pydantic/", "confection/",
    "wasabi/", "weasel/", "catalogue/", "cloudpathlib/", "smart_open/",
    "typer/", "rich/", "click/", "tqdm/", "packaging/", "ddgs/", "primp/",
    "duckduckgo_search/", "pytz/", "tzdata/", "dns/",
)

_WIN_USER_RX = re.compile(rb"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]{1,2}" + b"Users" + rb"[\\/]{1,2}([^\\\s/\"'<>|\x00]{1,80})", re.I)
_POSIX_HOME_RX = re.compile(rb"(?<![A-Za-z0-9_/])/(?:home|" + b"Users)/([A-Za-z0-9_.-]+)")
_TOKEN_RX = re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})")
_ABS_CODE_PATH_RX = re.compile(r"^(?:[A-Za-z]:[\\/]|/)")

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "node_modules", "build"}
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_META_CHUNKS = {"tEXt", "iTXt", "zTXt", "tIME", "eXIf", "iCCP", "caNv", "pCAL"}
_INNO_SIG = b"Inno Setup Setup Data ("
_PYI_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_PYI_COOKIE_LEN = 88
_CHUNK = 8 << 20
_PREFIX_CAP = 220 << 20
_FILTER_BLOCK = 0x10000


def _collect_markers(extra_markers=None):
    markers = set()
    candidates = [os.environ.get("USERNAME", ""), os.environ.get("USER", ""), Path.home().name]
    try:
        candidates.append(getpass.getuser())
    except Exception:
        pass
    try:
        for key in ("user.name", "user.email"):
            val = subprocess.check_output(
                ["git", "config", "--get", key], stderr=subprocess.DEVNULL, text=True
            ).strip()
            if val:
                candidates.append(val)
                if "@" in val:
                    candidates.append(val.split("@", 1)[0])
    except Exception:
        pass
    for env_key in ("PRIVATE_MARKERS", "SCRUB_MARKERS", "MAILFACT_PRIVATE_MARKERS"):
        sep = ";" if env_key == "MAILFACT_PRIVATE_MARKERS" else ","
        for part in os.environ.get(env_key, "").split(sep):
            if part.strip():
                candidates.append(part.strip())
    if extra_markers:
        candidates.extend(extra_markers)
    for item in candidates:
        low = item.strip().lower()
        if len(low) >= 4 and low not in _CI_SAFE_USERS:
            markers.add(item.strip())
    rxs = []
    for m in sorted(markers, key=len, reverse=True):
        rxs.append(re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(m.encode("utf-8")) + rb"(?![A-Za-z0-9_])", re.I))
        rxs.append(re.compile(re.escape(m.encode("utf-16-le")), re.I))
    return rxs


def _is_vendor_internal(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    if "/_internal/" in norm:
        sub = norm.split("/_internal/", 1)[1]
    elif norm.startswith("_internal/"):
        sub = norm.split("_internal/", 1)[1]
    else:
        return False
    if os.path.splitext(norm)[1] in _VENDOR_PATH_SKIP_EXT:
        return True
    # Only our own bundled directories/files under _internal/ should trigger upstream author path checks
    if sub.startswith(("core/", "ui/", "api/", "assets/", "data/", "version")):
        return False
    return True


def _scan_payload(raw: bytes, label: str, marker_rxs: list, hits: list, check_paths: bool = True) -> None:
    if not raw:
        return
    if check_paths:
        for m in _WIN_USER_RX.finditer(raw):
            user = m.group(1).decode("utf-8", errors="ignore").lower()
            if user not in _SAFE_UPSTREAM_PATH_USERS:
                hits.append(f"{label}: Windows user profile path ({user})")
        for m in _POSIX_HOME_RX.finditer(raw):
            user = m.group(1).decode("utf-8", errors="ignore").lower()
            if user not in _SAFE_UPSTREAM_PATH_USERS:
                hits.append(f"{label}: POSIX home path ({user})")
    if _TOKEN_RX.search(raw):
        hits.append(f"{label}: GitHub token pattern")
    for rx in marker_rxs:
        if rx.search(raw):
            hits.append(f"{label}: local identity marker ({rx.pattern[:30]!r})")


def _scan_png_chunks(raw: bytes, label: str, hits: list) -> None:
    pos = raw.find(_PNG_SIG)
    while pos >= 0:
        p = pos + 8
        valid = True
        meta = []
        while p + 8 <= len(raw):
            ln = struct.unpack_from(">I", raw, p)[0]
            ct = raw[p + 4 : p + 8]
            if not all(65 <= b <= 122 for b in ct) or p + 12 + ln > len(raw):
                valid = False
                break
            ts = ct.decode("ascii", "replace")
            if ts in _PNG_META_CHUNKS:
                meta.append(ts)
            p += 12 + ln
            if ts == "IEND":
                break
        if valid and meta:
            hits.append(f"{label}: PNG metadata chunks {meta}")
        pos = raw.find(_PNG_SIG, pos + 1)


def _scan_ico_bytes(raw: bytes, label: str, hits: list) -> None:
    if len(raw) < 6:
        return
    _r, itype, cnt = struct.unpack_from("<HHH", raw, 0)
    if itype != 1 or 6 + cnt * 16 > len(raw):
        return
    for idx in range(cnt):
        _w, _h, _c, _res, _pl, _bpp, sz, off = struct.unpack_from("<BBBBHHII", raw, 6 + idx * 16)
        if off + sz <= len(raw):
            sub = raw[off : off + sz]
            if sub.startswith(_PNG_SIG):
                _scan_png_chunks(sub, f"{label}#ico[{idx}]", hits)


def _iter_rsrc(rsrc_dir, seen=None):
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
    for e in getattr(rsrc_dir, "entries", []) or []:
        sub = getattr(e, "directory", None)
        if sub is not None:
            yield from _iter_rsrc(sub, seen)


def _scan_pe(path: Path, raw: bytes, label: str, hits: list) -> None:
    if not pefile:
        hits.append(f"{label}: pefile required for PE inspection")
        return
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as e:
        hits.append(f"{label}: PE parse error: {e}")
        return
    try:
        if pe.FILE_HEADER.TimeDateStamp not in _EPOCHS:
            hits.append(f"{label}: COFF TimeDateStamp {hex(pe.FILE_HEADER.TimeDateStamp)}")
        if pe.OPTIONAL_HEADER.CheckSum != pe.generate_checksum():
            hits.append(f"{label}: PE CheckSum mismatch")
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        if sec.VirtualAddress != 0 or sec.Size != 0:
            hits.append(f"{label}: unexpected SECURITY directory")
        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            if dbg.struct.TimeDateStamp not in _EPOCHS:
                hits.append(f"{label}: DEBUG TimeDateStamp {hex(dbg.struct.TimeDateStamp)}")
            pdb = getattr(getattr(dbg, "entry", None), "PdbFileName", b"")
            if pdb:
                ps = pdb.rstrip(b"\x00").decode("utf-8", errors="replace")
                if "\\" in ps or "/" in ps:
                    hits.append(f"{label}: PDB path leaked ({ps})")
        for attr in ("DIRECTORY_ENTRY_EXPORT", "DIRECTORY_ENTRY_LOAD_CONFIG",
                     "DIRECTORY_ENTRY_BOUND_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            obj = getattr(pe, attr, None)
            if obj is not None:
                for item in (obj if isinstance(obj, list) else [obj]):
                    st = getattr(item, "struct", None)
                    if st is not None and hasattr(st, "TimeDateStamp"):
                        if st.TimeDateStamp not in _EPOCHS and st.TimeDateStamp != 0xFFFFFFFF:
                            hits.append(f"{label}: {attr} TimeDateStamp {hex(st.TimeDateStamp)}")
        for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            st = getattr(imp, "struct", None)
            if st is not None and st.TimeDateStamp not in _EPOCHS and st.TimeDateStamp != 0xFFFFFFFF:
                hits.append(f"{label}: IMPORT TimeDateStamp {hex(st.TimeDateStamp)}")
        for st in _iter_rsrc(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)):
            if st.TimeDateStamp not in _EPOCHS:
                hits.append(f"{label}: .rsrc node TimeDateStamp {hex(st.TimeDateStamp)}")
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if rt.id == 3:
                    for ne in getattr(rt.directory, "entries", []) or []:
                        for le in getattr(ne.directory, "entries", []) or []:
                            ds = le.data.struct
                            _scan_png_chunks(pe.get_data(ds.OffsetToData, ds.Size), f"{label}#RT_ICON", hits)
        if path.name.lower() in ("mailfact.exe", "mailfact-standalone.exe"):
            if hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO:
                hits.append(f"{label}: unexpected VS_FIXEDFILEINFO resource present")
            if hasattr(pe, "FileInfo"):
                for fl in pe.FileInfo:
                    for fi in fl:
                        for st in getattr(fi, "StringTable", []) or []:
                            vmap = {k.decode("latin-1", "replace"): v.decode("utf-8", "replace").strip() for k, v in st.entries.items()}
                            non_empty = {k: v for k, v in vmap.items() if v}
                            if non_empty:
                                hits.append(f"{label}: unexpected VersionInfo strings {non_empty}")
        elif path.name.lower() == "mailfact-setup.exe" and hasattr(pe, "FileInfo"):
            for fl in pe.FileInfo:
                for fi in fl:
                    for st in getattr(fi, "StringTable", []) or []:
                        vmap = {k.decode("latin-1", "replace"): v.decode("utf-8", "replace").strip() for k, v in st.entries.items()}
                        for bad_key in ("CompanyName", "LegalCopyright", "LegalTrademarks"):
                            if vmap.get(bad_key, ""):
                                hits.append(f"{label}: unexpected installer VersionInfo {bad_key}={vmap[bad_key]!r}")
                        cmt = vmap.get("Comments", "")
                        if cmt and cmt != "This installation was built with Inno Setup.":
                            hits.append(f"{label}: unexpected installer VersionInfo Comments={cmt!r}")
    finally:
        pe.close()


def _walk_code_object(co: types.CodeType, label: str, marker_rxs: list, hits: list, is_own: bool) -> None:
    stack = [co]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, types.CodeType):
            continue
        for field_val in (cur.co_filename, cur.co_name):
            if isinstance(field_val, str) and field_val:
                _scan_payload(field_val.encode("utf-8", errors="replace"), label, marker_rxs, hits, check_paths=is_own)
                if is_own and field_val == cur.co_filename and _ABS_CODE_PATH_RX.match(field_val):
                    hits.append(f"{label}: own module has absolute co_filename ({field_val})")
        for const in cur.co_consts:
            if isinstance(const, types.CodeType):
                stack.append(const)
            elif isinstance(const, str) and const:
                _scan_payload(const.encode("utf-8", errors="replace"), label, marker_rxs, hits, check_paths=is_own)
            elif isinstance(const, bytes) and const:
                _scan_payload(const, label, marker_rxs, hits, check_paths=is_own)


def _scan_pyz_object(pyz, prefix: str, marker_rxs: list, hits: list) -> int:
    mods_scanned = 0
    own_prefixes = ("core", "ui", "api", "main", "cli")
    for mod in list(pyz.toc):
        try:
            raw = pyz.extract(mod, raw=True)
        except Exception as e:
            hits.append(f"{prefix}/{mod}: PYZ extract failed: {e}")
            continue
        if raw is None:
            continue
        mods_scanned += 1
        try:
            data = zlib.decompress(raw)
        except zlib.error:
            data = raw
        is_own = mod in own_prefixes or mod.startswith(tuple(p + "." for p in own_prefixes))
        target = f"{prefix}/{mod}"
        _scan_payload(data, target, marker_rxs, hits, check_paths=is_own)
        parsed = None
        for sl in (data, data[16:] if len(data) > 16 else b""):
            if not sl:
                continue
            try:
                cand = marshal.loads(sl)
                if isinstance(cand, types.CodeType):
                    parsed = cand
                    break
            except Exception:
                continue
        if parsed is None:
            hits.append(f"{target}: PYZ bytecode marshal parse failed")
        else:
            _walk_code_object(parsed, target, marker_rxs, hits, is_own=is_own)
    return mods_scanned


def _scan_pyinstaller_exe(exe_path: Path, label: str, marker_rxs: list, hits: list) -> int:
    try:
        from PyInstaller.archive.readers import CArchiveReader
    except ImportError as e:
        hits.append(f"{label}: PyInstaller CArchiveReader unavailable ({e})")
        return 0
    try:
        arch = CArchiveReader(str(exe_path))
    except Exception as e:
        hits.append(f"{label}: CArchiveReader open failed ({e})")
        return 0
    mods = 0
    for entry in list(arch.toc):
        if isinstance(entry, str) and entry.upper().endswith(".PYZ"):
            try:
                pyz = arch.open_embedded_archive(entry)
                mods += _scan_pyz_object(pyz, f"{label}#{entry}", marker_rxs, hits)
            except Exception as e:
                hits.append(f"{label}#{entry}: PYZ open failed ({e})")
        else:
            try:
                data = arch.extract(entry)
            except Exception as e:
                hits.append(f"{label}#{entry}: extract failed ({e})")
                continue
            if data:
                ext = os.path.splitext(str(entry))[1].lower()
                if ext == ".png":
                    _scan_png_chunks(data, f"{label}#{entry}", hits)
                elif ext == ".ico":
                    _scan_ico_bytes(data, f"{label}#{entry}", hits)
                else:
                    _scan_payload(data, f"{label}#{entry}", marker_rxs, hits, check_paths=False)
    return mods


def _lzma1(raw):
    d = raw[0]
    lc, d = d % 9, d // 9
    lp, pb = d % 5, d // 5
    ds = struct.unpack_from("<I", raw, 1)[0]
    dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": ds}])
    return dec.decompress(bytes(raw[5:]))


def _inno_block(data, pos):
    for fmt in ("<IB", "<QB"):
        w = struct.calcsize(fmt)
        if pos + 4 + w > len(data):
            continue
        crc = struct.unpack_from("<I", data, pos)[0]
        if (zlib.crc32(data[pos + 4 : pos + 4 + w]) & 0xFFFFFFFF) != crc:
            continue
        sz, comp = struct.unpack_from(fmt, data, pos + 4)
        p = pos + 4 + w
        end = p + sz
        if end > len(data):
            continue
        buf = bytearray()
        ok = True
        while p < end:
            ccrc = struct.unpack_from("<I", data, p)[0]
            p += 4
            n = min(4096, end - p)
            ch = data[p : p + n]
            if (zlib.crc32(ch) & 0xFFFFFFFF) != ccrc:
                ok = False
                break
            buf += ch
            p += n
        if ok:
            return (_lzma1(buf) if comp else bytes(buf)), end
    return None


def _crc_rec(data, pos, mx=256):
    if pos + 4 > len(data):
        return None
    crc = struct.unpack_from("<I", data, pos)[0]
    for ln in range(1, mx + 1):
        if (zlib.crc32(data[pos + 4 : pos + 4 + ln]) & 0xFFFFFFFF) == crc:
            return ln
    return None


def _inno_blocks(data, pos):
    blocks = []
    blk = _inno_block(data, pos)
    if blk is None:
        ln = _crc_rec(data, pos)
        if ln is None:
            return [], pos
        pos += 4 + ln
        blk = _inno_block(data, pos)
    while blk is not None:
        raw, pos = blk
        blocks.append(raw)
        blk = _inno_block(data, pos)
    return blocks, pos


def _dict_lzma2(p):
    if p == 40:
        return 0xFFFFFFFF
    return (2 | (p & 1)) << (p // 2 + 11)


def _find_zlb(data):
    i = data.find(b"zlb\x1a")
    while i >= 0:
        try:
            d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": _dict_lzma2(data[i + 4])}])
            d.decompress(data[i + 5 : i + 5 + 65536], max_length=4096)
            return i
        except Exception:
            i = data.find(b"zlb\x1a", i + 1)
    return None


def _unfilter_inno(data):
    b = bytearray(data)
    n = len(b)
    for c in range(0, n, _FILTER_BLOCK):
        lim = c + min(_FILTER_BLOCK, n - c) - 4
        i = c
        while i < lim:
            e8 = b.find(b"\xe8", i, lim)
            e9 = b.find(b"\xe9", i, lim)
            cands = [x for x in (e8, e9) if x >= 0]
            if not cands:
                break
            i = min(cands) + 1
            if b[i + 3] in (0x00, 0xFF):
                addr = (i + 4) & 0xFFFFFF
                enc = b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)
                rel = (enc - addr) & 0xFFFFFF
                b[i] = rel & 0xFF
                b[i + 1] = (rel >> 8) & 0xFF
                b[i + 2] = (rel >> 16) & 0xFF
                if rel & 0x800000:
                    b[i + 3] ^= 0xFF
            i += 4
    return bytes(b)


def _check_inno_setup0_times(blob: bytes, label: str, hits: list) -> None:
    ft_lo = (int(datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) + _FILETIME_EPOCH_DIFF) * 10**7
    ft_hi = (int(datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) + _FILETIME_EPOCH_DIFF) * 10**7
    for off in range(len(blob) - 7):
        if blob[off + 7] == 0x01 and blob[off + 6] in (0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF):
            val = struct.unpack_from("<Q", blob, off)[0]
            if ft_lo <= val <= ft_hi and val % 10_000_000 == 0:
                dt = datetime.datetime.fromtimestamp(val / 10**7 - _FILETIME_EPOCH_DIFF, tz=datetime.timezone.utc)
                hits.append(f"{label}: setup-0 non-1980 FILETIME {dt.isoformat()}")


def _scan_inno(raw: bytes, label: str, marker_rxs: list, hits: list) -> None:
    i = raw.find(_INNO_SIG)
    blocks = []
    while i >= 0:
        blocks, _ = _inno_blocks(raw, i + 64)
        if blocks:
            break
        i = raw.find(_INNO_SIG, i + 1)
    if not blocks:
        hits.append(f"{label}: Inno setup-0 blocks failed to parse")
        return
    blob = b"".join(blocks)
    _scan_payload(blob, f"{label}#setup-0", marker_rxs, hits, check_paths=False)
    _check_inno_setup0_times(blob, label, hits)
    zi = _find_zlb(raw)
    if zi is None:
        hits.append(f"{label}: Inno setup-1 stream not found")
        return
    p = zi + 4
    dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": _dict_lzma2(raw[p])}])
    p += 1
    prefix = bytearray()
    tail = b""
    while p < len(raw) and not dec.eof:
        chunk = dec.decompress(raw[p : p + _CHUNK])
        p += _CHUNK
        if len(prefix) < _PREFIX_CAP:
            prefix += chunk[: _PREFIX_CAP - len(prefix)]
        win = tail + chunk
        _scan_payload(win, f"{label}#setup-1", marker_rxs, hits, check_paths=False)
        tail = win[-256:]
    k = prefix.find(_PYI_COOKIE)
    if k >= 0:
        end = k + _PYI_COOKIE_LEN
        alen = struct.unpack_from("!I", prefix, k + 8)[0]
        astart = end - alen
        j = prefix.rfind(b"MZ", 0, max(0, astart) + 1)
        restored = False
        while j >= 0 and astart - j <= 32 << 20:
            if j + 0x40 <= astart:
                e_lfanew = struct.unpack_from("<I", prefix, j + 0x3C)[0]
                if not (0 < e_lfanew < 4096 and j + e_lfanew + 4 <= astart and prefix[j + e_lfanew : j + e_lfanew + 4] == b"PE\x00\x00"):
                    j = prefix.rfind(b"MZ", 0, j)
                    continue
            else:
                j = prefix.rfind(b"MZ", 0, j)
                continue
            exe_bytes = _unfilter_inno(prefix[j:end])
            fd, tmp = tempfile.mkstemp(suffix=".exe")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(exe_bytes)
                from PyInstaller.archive.readers import CArchiveReader
                try:
                    arch = CArchiveReader(tmp)
                    pyz_names = [e for e in arch.toc if isinstance(e, str) and e.upper().endswith(".PYZ")]
                    if pyz_names:
                        pyz = arch.open_embedded_archive(pyz_names[0])
                        for m in list(pyz.toc)[:20]:
                            pyz.extract(m, raw=True)
                        _scan_pe(Path("MailFact.exe"), exe_bytes, f"{label}#embedded.exe", hits)
                        _scan_pyinstaller_exe(Path(tmp), f"{label}#embedded.exe", marker_rxs, hits)
                        restored = True
                        break
                except Exception:
                    pass
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            j = prefix.rfind(b"MZ", 0, j)
        if not restored:
            hits.append(f"{label}: embedded PyInstaller exe in setup-1 could not be restored")


def _scan_zip(raw: bytes, label: str, marker_rxs: list, hits: list) -> None:
    is_base_lib = os.path.basename(label).lower() == "base_library.zip"
    with zipfile.ZipFile(io.BytesIO(raw), "r") as z:
        if z.comment:
            hits.append(f"{label}: zip comment present")
        for info in z.infolist():
            if info.date_time != ZIP_DT:
                hits.append(f"{label}!{info.filename}: zip date={info.date_time}")
            if info.extra:
                hits.append(f"{label}!{info.filename}: zip extra bytes={len(info.extra)}")
            if info.comment:
                hits.append(f"{label}!{info.filename}: zip entry comment present")
            if info.create_system != 0:
                hits.append(f"{label}!{info.filename}: zip create_system={info.create_system}")
            if info.filename.endswith("/"):
                continue
            member = z.read(info.filename)
            ext = os.path.splitext(info.filename)[1].lower()
            if ext == ".png":
                _scan_png_chunks(member, f"{label}!{info.filename}", hits)
            elif ext == ".ico":
                _scan_ico_bytes(member, f"{label}!{info.filename}", hits)
            elif ext == ".zip" and member[:4] == b"PK\x03\x04":
                _scan_zip(member, f"{label}!{info.filename}", marker_rxs, hits)
            elif ext == ".exe" and member[:2] == b"MZ":
                if not _is_vendor_internal(info.filename):
                    _scan_pe(Path(os.path.basename(info.filename)), member, f"{label}!{info.filename}", hits)
            elif ext not in (".dll", ".pyd", ".so", ".jpg", ".gif", ".ttf", ".otf", ".woff", ".woff2"):
                chk = (not is_base_lib) and (not _is_vendor_internal(info.filename))
                _scan_payload(member, f"{label}!{info.filename}", marker_rxs, hits, check_paths=chk)


def _scan_file(path: Path, marker_rxs: list, hits: list) -> None:
    raw = path.read_bytes()
    label = str(path)
    ext = path.suffix.lower()
    if ext == ".png":
        _scan_png_chunks(raw, label, hits)
    elif ext == ".ico":
        _scan_ico_bytes(raw, label, hits)
    elif ext == ".zip":
        _scan_zip(raw, label, marker_rxs, hits)
    elif ext == ".exe":
        if _is_vendor_internal(label):
            return
        _scan_pe(path, raw, label, hits)
        if _INNO_SIG in raw:
            _scan_inno(raw, label, marker_rxs, hits)
        else:
            _scan_payload(raw, label, marker_rxs, hits, check_paths=False)
            _scan_pyinstaller_exe(path, label, marker_rxs, hits)
    elif ext not in (".dll", ".pyd", ".so", ".jpg", ".gif", ".ttf", ".otf", ".woff", ".woff2"):
        # Also detect zip-disguised or zip files already handled above; check paths only for own files
        is_own_path = any(seg in label.replace("\\", "/").lower() for seg in ("/core/", "/ui/", "/api/", "/assets/", "/data/")) and not _is_vendor_internal(label)
        _scan_payload(raw, label, marker_rxs, hits, check_paths=is_own_path)


def scan_path(target_str: str) -> int:
    target = Path(target_str)
    if not target.exists():
        print(f"DEEP_SCAN_FAIL missing target: {target_str}", file=sys.stderr)
        return 1
    marker_rxs = _collect_markers()
    hits = []
    files = 0
    if target.is_file():
        _scan_file(target, marker_rxs, hits)
        files = 1
    else:
        for root, dirs, fns in os.walk(target):
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
            for fn in fns:
                _scan_file(Path(root) / fn, marker_rxs, hits)
                files += 1
    if hits:
        print("DEEP SCAN FOUND LEAKS:", file=sys.stderr)
        for h in sorted(set(hits))[:40]:
            print(f"  - {h}", file=sys.stderr)
        return 1
    print(f"DEEP_SCAN_OK target={target_str} files={files}")
    return 0


class _DummyPyz:
    toc = ["core.paths"]
    def __init__(self, blob): self._blob = blob
    def extract(self, _mod, raw=True): return self._blob


def run_selftest() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="mf_deep_selftest_"))
    try:
        marker_rxs = _collect_markers(["selftest_user"])
        dirty = ("C:\\" + "Users\\selftest_user\\Desktop ghp_" + "A" * 36).encode("utf-8")
        hits = []
        _scan_payload(dirty, "leak.txt", marker_rxs, hits, check_paths=True)
        if len(hits) < 3:
            print("SELFTEST_FAIL leak scanner missed synthetic sample", file=sys.stderr)
            return 1
        code_obj = compile("x = 1", "C:\\" + "Users\\selftest_user\\core\\paths.py", "exec")
        pyz_hits = []
        _scan_pyz_object(_DummyPyz(zlib.compress(marshal.dumps(code_obj))), "selftest#PYZ", marker_rxs, pyz_hits)
        if not pyz_hits:
            print("SELFTEST_FAIL PYZ scanner missed absolute co_filename", file=sys.stderr)
            return 1
        bad_ft = (int(datetime.datetime(2025, 6, 1, 12, 0, tzinfo=datetime.timezone.utc).timestamp()) + _FILETIME_EPOCH_DIFF) * 10**7
        inno_hits = []
        _check_inno_setup0_times(b"hdr\x00" + struct.pack("<Q", bad_ft) + b"\x00" * 16, "selftest-setup.exe", inno_hits)
        if not inno_hits:
            print("SELFTEST_FAIL Inno FILETIME check missed 2025 timestamp", file=sys.stderr)
            return 1
        clean_txt = tmp_dir / "clean.txt"
        clean_txt.write_text("neutral 1980-01-01", encoding="utf-8")
        if scan_path(str(clean_txt)) != 0:
            print("SELFTEST_FAIL clean fixture triggered false positive", file=sys.stderr)
            return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("DEEP_SCAN_SELFTEST_OK")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--selftest", action="store_true")
    p.add_argument("targets", nargs="*")
    args = p.parse_args()
    if args.selftest:
        return run_selftest()
    for t in (args.targets or ["dist/MailFact"]):
        if scan_path(t) != 0:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
