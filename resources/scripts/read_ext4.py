#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
read_ext4.py — Lector forense ext4 en solo-lectura (stdlib puro, cero montaje/drivers)

Lee superbloque, descriptores de grupo, inodos (extents 0xF30A y bloques directos/indirectos)
y directorios sobre una imagen `.img`/`.raw` o dispositivo explícito, respetando lecturas
alineadas a sector de 512 bytes en Windows y truncado exacto a `i_size` para preservar SHA256.

Cero rutas o índices de partición fijos del host (R20/R32).
"""
import argparse
import hashlib
import os
import struct
import sys
import tempfile

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

EXT4_SUPER_MAGIC = 0xEF53
EXT4_EXTENTS_FL = 0x00080000
EXT4_EXTENT_MAGIC = 0xF30A
EXT4_FEATURE_INCOMPAT_64BIT = 0x0080
SECTOR_SIZE = 512


class Ext4Reader:
    def __init__(self, image_path: str, partition_index: int | None = None, offset: int | None = None):
        self.image_path = image_path
        self.f = open(image_path, "rb")
        if offset is not None:
            self.partition_offset = int(offset)
        elif partition_index is not None:
            self.partition_offset = self._find_gpt_partition_offset(partition_index)
        else:
            self.partition_offset = self._auto_detect_offset()
        self._parse_superblock()
        self._read_first_group_descriptor()

    def close(self) -> None:
        if getattr(self, "f", None):
            self.f.close()
            self.f = None

    def __enter__(self) -> "Ext4Reader":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _read_aligned(self, position: int, size: int) -> bytes:
        """Lee respetando alineamiento de sector (512B), obligatorio en discos crudos Windows."""
        if size <= 0:
            return b""
        start_sector = position // SECTOR_SIZE
        offset_in_sector = position % SECTOR_SIZE
        sectors_to_read = (offset_in_sector + size + SECTOR_SIZE - 1) // SECTOR_SIZE
        self.f.seek(start_sector * SECTOR_SIZE)
        data = self.f.read(sectors_to_read * SECTOR_SIZE)
        return data[offset_in_sector : offset_in_sector + size]

    def list_gpt_partitions(self, max_entries: int = 128) -> list[dict]:
        """Enumera particiones GPT si existe cabecera 'EFI PART' en LBA 1."""
        hdr = self._read_aligned(SECTOR_SIZE, SECTOR_SIZE)
        if hdr[:8] != b"EFI PART":
            return []
        part_lba = struct.unpack_from("<Q", hdr, 72)[0]
        num_parts = min(struct.unpack_from("<I", hdr, 80)[0], max_entries)
        entry_size = struct.unpack_from("<I", hdr, 84)[0] or 128
        raw = self._read_aligned(part_lba * SECTOR_SIZE, num_parts * entry_size)
        parts: list[dict] = []
        for idx in range(num_parts):
            off = idx * entry_size
            entry = raw[off : off + entry_size]
            if len(entry) < 56 or entry[:16] == b"\x00" * 16:
                continue
            lba_start, lba_end = struct.unpack_from("<QQ", entry, 32)
            byte_off = lba_start * SECTOR_SIZE
            size_bytes = (lba_end - lba_start + 1) * SECTOR_SIZE
            sb = self._read_aligned(byte_off + 1024, 64)
            is_ext4 = len(sb) >= 58 and struct.unpack_from("<H", sb, 56)[0] == EXT4_SUPER_MAGIC
            name_raw = entry[56:128].decode("utf-16le", errors="ignore").rstrip("\x00")
            parts.append({
                "index": idx + 1,
                "lba_start": lba_start,
                "lba_end": lba_end,
                "offset": byte_off,
                "size_bytes": size_bytes,
                "is_ext4": is_ext4,
                "name": name_raw,
            })
        return parts

    def _find_gpt_partition_offset(self, part_num: int) -> int:
        if part_num < 1:
            raise ValueError("partition_index debe ser >= 1 (1-based en GPT)")
        parts = self.list_gpt_partitions(max_entries=max(128, part_num))
        for p in parts:
            if p["index"] == part_num:
                return p["offset"]
        raise RuntimeError(f"Partición GPT #{part_num} no encontrada en {self.image_path}")

    def _auto_detect_offset(self) -> int:
        sb0 = self._read_aligned(1024, 64)
        if len(sb0) >= 58 and struct.unpack_from("<H", sb0, 56)[0] == EXT4_SUPER_MAGIC:
            return 0
        ext4_parts = [p for p in self.list_gpt_partitions() if p["is_ext4"]]
        if len(ext4_parts) == 1:
            return ext4_parts[0]["offset"]
        if len(ext4_parts) > 1:
            idxs = ", ".join(str(p["index"]) for p in ext4_parts)
            raise RuntimeError(
                f"Múltiples particiones ext4 detectadas ({idxs}); especifica --partition <N> o --offset <BYTES>"
            )
        raise RuntimeError("No se detectó superbloque ext4 en offset 0 ni en tabla GPT")

    def _parse_superblock(self) -> None:
        sb = self._read_aligned(self.partition_offset + 1024, 1024)
        if len(sb) < 256:
            raise RuntimeError("Imagen truncada: no se pudo leer el superbloque ext4")
        magic = struct.unpack_from("<H", sb, 56)[0]
        if magic != EXT4_SUPER_MAGIC:
            raise RuntimeError(f"Superbloque inválido en offset {self.partition_offset}: magic={hex(magic)}")

        self.inodes_count = struct.unpack_from("<I", sb, 0)[0]
        self.blocks_count_lo = struct.unpack_from("<I", sb, 4)[0]
        self.first_data_block = struct.unpack_from("<I", sb, 20)[0]
        log_block_size = struct.unpack_from("<I", sb, 24)[0]
        self.block_size = 1024 << log_block_size
        self.blocks_per_group = struct.unpack_from("<I", sb, 32)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 40)[0]
        rev_level = struct.unpack_from("<I", sb, 76)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if rev_level >= 1 else 128
        self.feature_incompat = struct.unpack_from("<I", sb, 96)[0]
        if self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT:
            desc_sz = struct.unpack_from("<H", sb, 254)[0]
            self.desc_size = desc_sz if desc_sz >= 64 else 64
        else:
            self.desc_size = 32

    def _group_desc_offset(self, group_num: int) -> int:
        gd_block = (self.first_data_block + 1) if self.block_size == 1024 else 1
        return self.partition_offset + (gd_block * self.block_size) + (group_num * self.desc_size)

    def _read_group_inode_table_block(self, group_num: int) -> int:
        gd = self._read_aligned(self._group_desc_offset(group_num), self.desc_size)
        lo = struct.unpack_from("<I", gd, 8)[0]
        hi = struct.unpack_from("<I", gd, 40)[0] if self.desc_size >= 64 else 0
        return (hi << 32) | lo

    def _read_first_group_descriptor(self) -> None:
        self.inode_table_block_g0 = self._read_group_inode_table_block(0)

    def _read_inode_raw(self, inode_num: int) -> bytes:
        if inode_num < 1:
            raise ValueError(f"inode_num inválido: {inode_num}")
        group_num = (inode_num - 1) // self.inodes_per_group
        index_in_group = (inode_num - 1) % self.inodes_per_group
        it_block = self.inode_table_block_g0 if group_num == 0 else self._read_group_inode_table_block(group_num)
        pos = self.partition_offset + (it_block * self.block_size) + (index_in_group * self.inode_size)
        return self._read_aligned(pos, self.inode_size)

    @staticmethod
    def _inode_file_size(inode_data: bytes) -> int:
        lo = struct.unpack_from("<I", inode_data, 4)[0]
        mode = struct.unpack_from("<H", inode_data, 0)[0]
        # En ext4 i_size_high (offset 108) aplica a ficheros regulares (S_IFREG=0x8000)
        hi = struct.unpack_from("<I", inode_data, 108)[0] if (mode & 0xF000) == 0x8000 and len(inode_data) >= 112 else 0
        return (hi << 32) | lo

    def _parse_legacy_blocks(self, inode_data: bytes, file_size: int) -> list[tuple[int, int, int]]:
        blocks_needed = (file_size + self.block_size - 1) // self.block_size
        if blocks_needed <= 0:
            return []
        blocks: list[tuple[int, int, int]] = []
        for i in range(min(12, blocks_needed)):
            ptr = struct.unpack_from("<I", inode_data, 40 + i * 4)[0]
            if ptr > 0:
                blocks.append((i, 1, ptr))
        if blocks_needed > 12:
            ind_ptr = struct.unpack_from("<I", inode_data, 40 + 48)[0]
            if ind_ptr > 0:
                ind_data = self._read_aligned(self.partition_offset + ind_ptr * self.block_size, self.block_size)
                for i in range(self.block_size // 4):
                    if len(blocks) >= blocks_needed:
                        break
                    ptr = struct.unpack_from("<I", ind_data, i * 4)[0]
                    if ptr > 0:
                        blocks.append((12 + i, 1, ptr))
        return blocks

    def _walk_extent_node(self, buf: bytes, offset: int) -> list[tuple[int, int, int]]:
        eh_magic, eh_entries, _eh_max, eh_depth = struct.unpack_from("<HHHH", buf, offset)
        if eh_magic != EXT4_EXTENT_MAGIC:
            return []
        pos = offset + 12
        extents: list[tuple[int, int, int]] = []
        if eh_depth == 0:
            for _ in range(eh_entries):
                e_block = struct.unpack_from("<I", buf, pos)[0]
                raw_len = struct.unpack_from("<H", buf, pos + 4)[0]
                e_len = raw_len & 0x7FFF
                e_start_hi = struct.unpack_from("<H", buf, pos + 6)[0]
                e_start_lo = struct.unpack_from("<I", buf, pos + 8)[0]
                phys = (e_start_hi << 32) | e_start_lo
                if e_len > 0 and phys > 0:
                    extents.append((e_block, e_len, phys))
                pos += 12
        else:
            for _ in range(eh_entries):
                ie_leaf_lo = struct.unpack_from("<I", buf, pos + 4)[0]
                ie_leaf_hi = struct.unpack_from("<H", buf, pos + 8)[0]
                child_block = (ie_leaf_hi << 32) | ie_leaf_lo
                child_buf = self._read_aligned(self.partition_offset + child_block * self.block_size, self.block_size)
                extents.extend(self._walk_extent_node(child_buf, 0))
                pos += 12
        return extents

    def _read_inode_bytes(self, inode_num: int) -> bytes:
        inode_data = self._read_inode_raw(inode_num)
        file_size = self._inode_file_size(inode_data)
        if file_size == 0:
            return b""
        flags = struct.unpack_from("<I", inode_data, 32)[0]
        mode = struct.unpack_from("<H", inode_data, 0)[0]
        # Fast symlink inline en i_block (<60 bytes, sin bloques asignados)
        if (mode & 0xF000) == 0xA000 and file_size < 60:
            return inode_data[40 : 40 + file_size]

        if flags & EXT4_EXTENTS_FL:
            extents = self._walk_extent_node(inode_data, 40)
        else:
            extents = self._parse_legacy_blocks(inode_data, file_size)

        extents.sort(key=lambda x: x[0])
        out = bytearray()
        cur_logical = 0
        for logical, length, physical in extents:
            if logical > cur_logical:
                sparse_bytes = min((logical - cur_logical) * self.block_size, file_size - len(out))
                if sparse_bytes > 0:
                    out.extend(b"\x00" * sparse_bytes)
                cur_logical = logical
            if len(out) >= file_size:
                break
            to_read = min(length * self.block_size, file_size - len(out))
            data_pos = self.partition_offset + physical * self.block_size
            out.extend(self._read_aligned(data_pos, to_read))
            cur_logical = logical + length
        return bytes(out[:file_size])

    def _list_directory_inode(self, inode_num: int) -> dict[str, dict]:
        dir_bytes = self._read_inode_bytes(inode_num)
        entries: dict[str, dict] = {}
        pos = 0
        n = len(dir_bytes)
        while pos + 8 <= n:
            d_inode = struct.unpack_from("<I", dir_bytes, pos)[0]
            rec_len = struct.unpack_from("<H", dir_bytes, pos + 4)[0]
            name_len = struct.unpack_from("<B", dir_bytes, pos + 6)[0]
            file_type = struct.unpack_from("<B", dir_bytes, pos + 7)[0]
            if rec_len < 8 or pos + rec_len > n:
                break
            if d_inode != 0 and name_len > 0:
                name = dir_bytes[pos + 8 : pos + 8 + name_len].decode("utf-8", errors="replace")
                if name not in (".", ".."):
                    child_raw = self._read_inode_raw(d_inode)
                    child_mode = struct.unpack_from("<H", child_raw, 0)[0]
                    is_dir = (file_type == 2) or ((child_mode & 0xF000) == 0x4000)
                    entries[name] = {
                        "inode": d_inode,
                        "type": file_type,
                        "is_dir": is_dir,
                        "size": self._inode_file_size(child_raw),
                    }
            pos += rec_len
        return entries

    def resolve_inode(self, ext4_path: str) -> tuple[int, bool]:
        """Resuelve una ruta POSIX dentro de la imagen ext4 a `(inode_num, is_dir)`."""
        clean = (ext4_path or "/").strip()
        parts = [p for p in clean.split("/") if p and p != "."]
        cur_inode = 2
        is_dir = True
        for seg in parts:
            if not is_dir:
                raise FileNotFoundError(f"Componente intermedio no es directorio en {ext4_path!r}")
            listing = self._list_directory_inode(cur_inode)
            if seg not in listing:
                raise FileNotFoundError(f"Ruta no encontrada en ext4: {ext4_path!r} (falta {seg!r})")
            cur_inode = listing[seg]["inode"]
            is_dir = listing[seg]["is_dir"]
        return cur_inode, is_dir

    def list_path(self, ext4_path: str = "/") -> dict[str, dict]:
        inode_num, is_dir = self.resolve_inode(ext4_path)
        if not is_dir:
            raise NotADirectoryError(f"No es un directorio: {ext4_path}")
        return self._list_directory_inode(inode_num)

    def read_path(self, ext4_path: str) -> bytes:
        inode_num, is_dir = self.resolve_inode(ext4_path)
        if is_dir:
            raise IsADirectoryError(f"Es un directorio: {ext4_path}")
        return self._read_inode_bytes(inode_num)


def _build_synthetic_ext4_image(img_path: str, sample_payload: bytes) -> None:
    """Construye una imagen ext4 mínima válida (bloques de 1024B, extents 0xF30A) para self-test."""
    block_size = 1024
    inode_size = 256
    total_blocks = 64
    img = bytearray(block_size * total_blocks)

    # Superbloque en offset 1024 (bloque 1)
    sb = memoryview(img)[1024:2048]
    struct.pack_into("<I", sb, 0, 16)          # s_inodes_count
    struct.pack_into("<I", sb, 4, total_blocks)
    struct.pack_into("<I", sb, 20, 1)          # s_first_data_block (1 para block_size=1024)
    struct.pack_into("<I", sb, 24, 0)          # s_log_block_size (1024 << 0 = 1024)
    struct.pack_into("<I", sb, 32, total_blocks)
    struct.pack_into("<I", sb, 40, 16)         # s_inodes_per_group
    struct.pack_into("<H", sb, 56, EXT4_SUPER_MAGIC)
    struct.pack_into("<I", sb, 76, 1)          # s_rev_level = dynamic
    struct.pack_into("<H", sb, 88, inode_size)
    struct.pack_into("<I", sb, 96, 0x0040)     # INCOMPAT_EXTENTS

    # Group descriptor 0 en bloque 2 (offset 2048): tabla de inodos en bloque 5
    inode_table_block = 5
    struct.pack_into("<I", img, 2048 + 8, inode_table_block)

    def _write_extent_inode(inode_no: int, mode: int, size: int, data_block: int) -> None:
        off = inode_table_block * block_size + (inode_no - 1) * inode_size
        struct.pack_into("<H", img, off + 0, mode)
        struct.pack_into("<I", img, off + 4, size)
        struct.pack_into("<I", img, off + 32, EXT4_EXTENTS_FL)
        # ext4_extent_header (magic, entries=1, max=4, depth=0, gen=0)
        struct.pack_into("<HHHHI", img, off + 40, EXT4_EXTENT_MAGIC, 1, 4, 0, 0)
        # ext4_extent (ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=data_block)
        struct.pack_into("<IHHI", img, off + 52, 0, 1, 0, data_block)

    def _pack_dirents(items: list[tuple[int, int, str]]) -> bytes:
        buf = bytearray(block_size)
        pos = 0
        for idx, (ino, ftype, name) in enumerate(items):
            nb = name.encode("utf-8")
            if idx == len(items) - 1:
                rec_len = block_size - pos
            else:
                rec_len = ((8 + len(nb) + 3) // 4) * 4
            struct.pack_into("<IHBB", buf, pos, ino, rec_len, len(nb), ftype)
            buf[pos + 8 : pos + 8 + len(nb)] = nb
            pos += rec_len
        return bytes(buf)

    # Bloque 20: directorio raíz (inodo 2) con subdirectorio "lab" (inodo 3)
    img[20 * block_size : 21 * block_size] = _pack_dirents([(2, 2, "."), (2, 2, ".."), (3, 2, "lab")])
    _write_extent_inode(2, 0x41ED, block_size, 20)

    # Bloque 21: directorio "/lab" (inodo 3) con fichero "sample.txt" (inodo 4)
    img[21 * block_size : 22 * block_size] = _pack_dirents([(3, 2, "."), (2, 2, ".."), (4, 1, "sample.txt")])
    _write_extent_inode(3, 0x41ED, block_size, 21)

    # Bloque 22: contenido exacto de "/lab/sample.txt" (inodo 4, truncado por i_size)
    img[22 * block_size : 22 * block_size + len(sample_payload)] = sample_payload
    _write_extent_inode(4, 0x81A4, len(sample_payload), 22)

    with open(img_path, "wb") as f:
        f.write(img)


def self_test() -> None:
    expected = b"ext4-oracle-verification-nonce-7c9e2a\nlinea-2-integridad-exacta\n"
    expected_sha = hashlib.sha256(expected).hexdigest()
    with tempfile.TemporaryDirectory(prefix="ext4_test_") as td:
        img_path = os.path.join(td, "synthetic_ext4.img")
        _build_synthetic_ext4_image(img_path, expected)
        with Ext4Reader(img_path) as reader:
            root_entries = reader.list_path("/")
            if "lab" not in root_entries or not root_entries["lab"]["is_dir"]:
                raise RuntimeError(f"list_path('/') no encontró directorio 'lab': {root_entries}")
            lab_entries = reader.list_path("/lab")
            if "sample.txt" not in lab_entries or lab_entries["sample.txt"]["size"] != len(expected):
                raise RuntimeError(f"list_path('/lab') tamaño inesperado: {lab_entries}")
            extracted = reader.read_path("/lab/sample.txt")
            got_sha = hashlib.sha256(extracted).hexdigest()
            if got_sha != expected_sha or extracted != expected:
                raise RuntimeError(f"SHA256 mismatch: got={got_sha} expected={expected_sha}")
    print(f"EXT4-SUPERBLOCK OK (magic=0xef53 extents=0xf30a)")
    print(f"EXT4-READ OK bytes={len(expected)} sha256={expected_sha}")
    print("SELF-TEST PASS (synthetic ext4 image -> list_path -> read_path -> exact i_size & SHA256 match)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Lector forense ext4 en solo-lectura (stdlib puro, sin montar ni drivers)"
    )
    ap.add_argument("--image", "--disk", dest="image", help="Ruta a imagen .img/.raw o dispositivo en solo-lectura")
    ap.add_argument("--partition", type=int, default=None, help="Índice de partición GPT (1-based)")
    ap.add_argument("--offset", type=int, default=None, help="Offset exacto en bytes al inicio de la partición ext4")
    ap.add_argument("--list-partitions", action="store_true", help="Lista particiones GPT detectadas y marca ext4")
    ap.add_argument("--ls", default=None, metavar="EXT4_PATH", help="Lista entradas de un directorio (ej. / o /home)")
    ap.add_argument("--cat", default=None, metavar="EXT4_PATH", help="Imprime en UTF-8 el contenido de un archivo")
    ap.add_argument("--extract", default=None, metavar="EXT4_PATH", help="Extrae un archivo de ext4 a disco local")
    ap.add_argument("--out", default=None, metavar="LOCAL_PATH", help="Ruta destino local para --extract")
    ap.add_argument("--self-test", action="store_true", help="Ejecuta prueba determinista sobre imagen ext4 sintética")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.self_test:
            self_test()
            return 0
        if not args.image:
            ap.error("especifica --image <ruta> o ejecuta --self-test")

        if args.list_partitions:
            # Abrir sin exigir ext4 en offset 0
            with open(args.image, "rb") as raw_f:
                tmp = object.__new__(Ext4Reader)
                tmp.image_path = args.image
                tmp.f = raw_f
                parts = tmp.list_gpt_partitions()
            if not parts:
                print("No se encontró tabla GPT en la imagen indicada.")
                return 0
            for p in parts:
                tag = "EXT4" if p["is_ext4"] else "----"
                mb = p["size_bytes"] / (1024 * 1024)
                print(f"GPT #{p['index']:<2} [{tag}] offset={p['offset']:<14} size={mb:>9.1f} MB  name={p['name']}")
            return 0

        with Ext4Reader(args.image, partition_index=args.partition, offset=args.offset) as reader:
            if args.extract:
                if not args.out:
                    ap.error("--extract requiere --out <ruta_local>")
                data = reader.read_path(args.extract)
                with open(args.out, "wb") as fout:
                    fout.write(data)
                sha = hashlib.sha256(data).hexdigest()
                print(f"EXTRACTED {args.extract} -> {args.out} ({len(data)} bytes) SHA256={sha}")
                return 0
            if args.cat:
                data = reader.read_path(args.cat)
                sys.stdout.write(data.decode("utf-8", errors="replace"))
                if not data.endswith(b"\n"):
                    sys.stdout.write("\n")
                return 0

            target_dir = args.ls or "/"
            entries = reader.list_path(target_dir)
            print(f"EXT4 {target_dir} (block_size={reader.block_size}, inode_size={reader.inode_size})")
            for name, info in sorted(entries.items()):
                kind = "DIR " if info["is_dir"] else "FILE"
                print(f"  [{kind}] inode={info['inode']:<8} {info['size']:>12,} B  {name}")
        return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
