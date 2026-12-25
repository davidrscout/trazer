# FIRMWARE & BINARY EXPLOITATION

> Para RE serio (decompilación, ASM, fuzzing) carga la skill `reverse-engineering`. Aquí: flujo orientado a explotación.

## 1. Extracción y análisis de firmware

```bash
binwalk firmware.bin                     # firmwares/sigs
binwalk -e firmware.bin                  # extrae automáticamente
# sin -e válido: extracción manual:
binwalk --dd=".*" firmware.bin ; unsquashfs para filesystems squashfs (si falla: probar sasquatch, custom offsets habituales en OEM)
file extracted/*                         # ordenar tipos: squashfs cramfs ubi jffs2 cpio
strings -n 8 extracted/* | grep -E "password|admin|root|passwd|key" | sort -u | head -40
```

**Password/secret mining en filesystem extraído**:
- `/etc/shadow`, `/etc/passwd`, `/etc/config*`, `/etc/default*`
- Scripts de arranque: `/etc/init.d/*`, rc.local → credenciales embebidas comunes.
- Certificados/keys privadas, tokens MQTT hardcodeados (`grep -r "mqtt\|broker"`).
- Comparar hash del password root contra rockyou si es crackeable.

## 2. Fuzzing binarios / servicios

```bash
# identificar targets: binarios con entradas potencialmente dañinas
checksec --file=./binary            # NX PIE RELRO Canary → guía la técnica
./binary                           # ¿daemon de red? (puertos escuchando = target remoto)
```

Técnicas por debida protección:

| Protección activa | Ruta |
|---|---|
| Sin canary | stack smash directo ret2win/plt |
| Con canary | leak del canary vía format string (`%x`/`%p` con printf controlado) y reuso |
| NX (no exec) | ROP: ROPgadget/pwntools → `system("/bin/sh")` (verificar que "/bin/sh" existe con strings) |
| PIE | requiere address leak (format string/GOT) antes de ROP |
| RELRO full | sin GOT overwrite; buscar hooks alternativos o `__libc_csu_init` style gadgets |

```python
# esqueleto estándar explotación remota con pwntools (Python3)
from pwn import *
io = remote("IP", PORT)
payload = cyclic(132) + p64(0xdeadbeef) ...
```
Comprobaciones obligatorias antes de proclamar explotabilidad:
1) control del registro IP confirmado con offset exacto (`cyclic find`);
2) crash reproducible en el MISMO offset dos veces;
3) acción observable real del payload (`id; uname` con output recibido).

## 3. Emulación del firmware encontrado (para encontrar bugs de red sin hardware)

```bash
# Firmadyne: emulación QEMU completa para routers/CPE ARM/MIPS sin hardware físico
./scripts/extract.sh firmware.bin && ./scripts/setup_qemu.sh
# Una vez booteado: curl contra la web interna, gdb attach a procesos, fuzz de servicios emulados
```

## 4. Protocolos embebidos / radio
ZigBee/Z-Wave/Bluetooth/BLE y otros protocolos se analizan con SDR (rtl_sdr/nRF sniffer) o herramientas dedicadas. Regla: solo monitoreo dentro de bandas permitidas legalmente, salvo ROE expreso para pruebas activas.

## ATT&CK mapping examples
T1600 hardware additions · T1200 hardware access · T1190 exploit public-facing component · T1547.012 bootkit persistence vía boot · T1500 compile-after-delivery style (firmware implants)

## Reglas anti-FP binary exploitation
Un crash ≠ vulnerabilidad explotable. Requisitos mínimos: control demostrado del registro IP (offset establecido con cyclic), el payload ejecuta una acción observable, y es reproducible dos veces. Antes de reportar: categorizar como DoS-only o RCE con evidencia.
