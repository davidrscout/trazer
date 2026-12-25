# KB-SMB-01 — Lectura SMB2 con BackupRequest bajo scope R33
Estado: ⚠️ PARCIAL | Origen: laboratorio Unclaimed Medium | Fecha última revisión: 2026-12-11

## ¿Cuándo? (señal-disparo)
Tienes una ruta SMB concreta y autorización documentada para leerla con una cuenta de prueba. El acceso de lectura se valida en el servidor; la pertenencia a un grupo no se toma como prueba suficiente de privilegios efectivos.

## Precondiciones
1. Engagement activo y host de la ruta UNC incluido en `scope_json`.
2. `SMB_USER` y `SMB_PASS` configurados desde el gestor seguro del entorno.
3. Dependencia `smbprotocol`/`smbclient` disponible en el Python del laboratorio. No es una herramienta de stdlib.
4. Destino local de salida inexistente: el script se niega a sobrescribirlo.

## Ejecución exacta
```powershell
$env:SMB_USER='<dominio\usuario>'
$env:SMB_PASS='<secreto desde el gestor seguro>'
python resources/scripts/smb_backup_read.py '\\<host-en-scope>\share\ruta\archivo.txt' copia_local.bin --db engagement.db --eng eng_01
# Control negativo local de contexto (mantiene el scope y las mismas credenciales):
$env:NOCTX='1'
python resources/scripts/smb_backup_read.py '\\<host-en-scope>\share\ruta\archivo.txt' control_neg.bin --db engagement.db --eng eng_01
```
La compuerta R33 valida el host antes de importar el cliente SMB o abrir una sesión. Si se define `SMB_HOST`, debe coincidir con el host de la ruta UNC.

## Parser/salida esperada
Imprime bytes leídos y SHA256, y guarda el contenido sin reemplazar un archivo local existente. El hash acredita integridad del archivo capturado, no autoría ni autorización.

## Prueba positiva (oráculo R39)
`python resources/scripts/smb_backup_read.py --self-test` prueba el parser UNC válido/inválido sin red ni credenciales. La lectura efectiva requiere un laboratorio autorizado con un archivo de contenido conocido y un control sin BackupRequest; ese contraste no se simula con el self-test local.

## Gotchas/confusiones
- BackupRequest afecta a la intención de apertura/lectura; esta receta solo lee y guarda un archivo.
- `NOCTX=1` elimina el contexto BackupRequest como control negativo.
- No afirmes evasión de AV ni que una cuenta tiene privilegios efectivos sin comprobarlo en el laboratorio.
- La compatibilidad exacta de la versión instalada de `smbprotocol` debe comprobarse con un fixture SMB autorizado; el self-test no cubre el protocolo de red.

## Historial versión
v2 (2026-12-11): scope obligatorio, salida sin sobrescritura, corrección de dependencia (no es stdlib) y eliminación de afirmaciones de evasión no verificadas.
