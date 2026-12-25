# MOBILE & HARDWARE — Android/iOS + capa física/IoT

## Android

```bash
apktool d app.apk -o out              # manifest, recursos, smali
jadx-gui app.apk                      # Java legible
grep -rEi "api[_-]?key|secret|password|token|http" out/ | head -50
unzip -p app.apk META-INF/*.RSA | keytool -printcert   # firma: debuggable? vieja?
```

**Manifest checklist**: `debuggable`, `allowBackup`, componentes `exported` sin permiso de protección.
**Dinámico**: `adb connect IP:5555` (ADB expuesto = shell directo); con Frida/Objection:
```bash
frida -U -f com.app -l ssl_bypass.js   # SSL pinning bypass
objection -g com.app explore           # keystores, memory hunt, plists
```
SSL pinning universal si no hay script: repack del APK (apktool → modificar network_security_config / stub frida-gadget → uber-apk-signer). Apps Flutter: usar `reflutter`. Obfuscación pesada: priorizar análisis dinámico sobre estático.

## iOS

```bash
# IPA = zip: unzip → binarios class-dump-dtxdecompilar con Ghidra/Hopper
# Sin jailbreak: backup vía libimobiledevice contiene bases de datos sqlite/plist con tokens y cookies
idevicebackup2 backup .
sqlite3 <backup>/Manifest.db '.tables'    # rutas reales dentro del backup
# Con jailbreak/Frida: keychain dump (passwords guardadas) es hallazgo de reporte
```

## Hardware / IoT físico

1. **Identificar puertos de debug**: UART/JTAG/SPI en la PCB (silkscreen, test pads, pinouts por datasheet del SoC).
2. **UART**: adaptador USB-TTL a 3.3V, baudrates comunes 115200/921600/57600/38400 (`screen /dev/ttyUSB0 115200`). Boot log y shell root sin password son lo más habitual en equipos embebidos.
3. **SPI flash dump**: chip SOIC8 + clip CH341A → `flashrom -p ch341a_spi -r dump.bin` → sigue en `modules/firmware-binary.md`.
4. **Radio**: 433MHz/868MHz SDR con rtl_4rs para capturar mandos y protocolos; Bluetooth BLE con nRF Connect/Wireshark; ZigBee/Z-Wave: KillerZ/KillerB style sniffing.

## Red IoT (protocolos)

```bash
nmap --script broadcast-* <target>
snmpwalk -v2c -c public <target>     # credenciales/ginfo de dispositivos gestionados
# Modbus (502): solo lectura de registros/MODBUS simulado como PoC de acceso PLC no destructivo
# Webs embebidas: diccionario propio con requests contra /login con creds default
```

## Reglas anti-FP móvil/hardware
- Secrets encontrados en APK/IPA se verifican contra el backend REAL con curl. Si responde 200 con datos, la clave vale.
- Identificación de pines UART confirmada antes de asumir consola completa (TX/RX cruzados, prueba señal con multímetro).
