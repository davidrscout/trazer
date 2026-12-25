# KB-EXT4-01 — Parsear particiones ext4 desde Windows SIN montar ni WSL-vivo
Estado: ✅ CLI parametrizada + self-test sintético SHA256 verificado (lectura de disco físico host sujeta a elevación R20) | Origen: **Handler Insane**

## ¿Cuándo? (señal-disparo)
Necesitas leer contenido de una partición ext4 (imagen `.img`/`.raw` o dispositivo en solo-lectura) desde Windows sin montarla ni instalar drivers externos (R7/R20).

## Precondiciones verificables
1. Python 3.10+ stdlib puro (`struct`, `argparse`, `hashlib` — cero dependencias externas).
2. Copia o imagen accesible en lectura (`--image <ruta.img>`), con autodetección de offset 0 / tabla GPT o `--partition <N>` / `--offset <BYTES>`.
3. Ruta del asset: `resources/scripts/read_ext4.py` (`22395` bytes, `py_compile` OK) — `sha256=2125971a9e1a2957e6053a10473c5d91cd3b38b9af7164d898994f08bbf71bb1`.

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/read_ext4.py --self-test
python resources/scripts/read_ext4.py --image evidencia.img --list-partitions
python resources/scripts/read_ext4.py --image evidencia.img --ls /
python resources/scripts/read_ext4.py --image evidencia.img --extract /ruta/archivo.txt --out copia_local.txt
```

## Parser/salida esperada
Salida real verificada de `--self-test`:
```
EXT4-SUPERBLOCK OK (magic=0xef53 extents=0xf30a)
EXT4-READ OK bytes=64 sha256=38b9863a33da8c432a96ee53c26f443a2cb4226947a8690c741f1afe93c09bb6
SELF-TEST PASS (synthetic ext4 image -> list_path -> read_path -> exact i_size & SHA256 match)
```

## Prueba positiva ESTA vez (oráculo R39 fila archivo-leído)
El lector resuelve superbloque (`0xEF53`) y árbol de extents (`0xF30A`), trunca exactamente a `i_size` (sin relleno de bloque) y verifica `SHA256(extraído) == SHA256(original)`.

## Gotchas/confusiones-minadas (CONFUSIONES)
- ❌ Nunca instalar drivers ext4 de terceros en el host humano (R20).
- ✅ Si el origen es evidencia única, trabajar sobre imagen `.img`/`.raw` en solo-lectura y verificar SHA256 antes y después (R32).
- ⚠️ En Windows, leer `\\.\PhysicalDriveN` directo exige sesión elevada aprobada por el supervisor (R20) y lecturas alineadas a 512B (ya garantizadas por `_read_aligned`).

## Historial versión
v1(2026-12-01): entrada inicial creada al consolidar R48 y detección G7 de recetas declaradas en índice.
v2(2026-12-01): normalización de cabecera `Historial versión` al formato estándar del recetario.
v3(2026-12-06): promoción inicial del script semilla (`sha256=02ab772c…`) con rutas de demo aún fijas.
v4(2026-12-11): eliminados disco e índice de partición fijos del host; añadida CLI `argparse` (`--image`, `--partition`, `--offset`, `--list-partitions`, `--ls`, `--cat`, `--extract`, `--self-test`), lectura alineada en todos los grupos de bloques, truncado exacto a `i_size` y prueba positiva SHA256 verificada sobre imagen ext4 sintética.