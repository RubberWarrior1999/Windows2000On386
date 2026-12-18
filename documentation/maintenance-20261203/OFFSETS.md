# Offsets, instrucciones y comprobación de identidad

## Convención obligatoria

Una dirección solo tiene sentido junto a su **módulo, SHA-256, revisión y dominio**. No trasladar un RVA a otra versión de NTOSKRNL/MSVCRT o a NT4/XP. Las variantes comprimidas de un CAB tienen identidad propia; sus bytes no se parchean usando el offset del PE descomprimido.

- **RVA:** relativo a la imagen PE. **VA:** base real de carga + RVA, incluyendo las reubicaciones que correspondan.
- **Offset de archivo:** si el RVA pertenece a una sección respaldada por el archivo, `PointerToRawData + RVA - VirtualAddress`; las cabeceras y las zonas virtuales requieren tratarse aparte. Usar las secciones del PE identificado.
- **Offset de ISO:** depende de la revisión, extensión/estructura del archivo y compresión. No se obtiene sumando un RVA al offset del CAB.
- **NE/16 bits:** segmento/selector y offset dependen de sus descriptores. No interpretar esos valores automáticamente como RVA PE.
- Los intervalos de bytes libres se documentan como `[inicio, fin)`, con final excluido.

El [catálogo anterior verificado](../history-v1-v26/sites-unique.csv) contiene offsets de archivo calculados contra los binarios fuente y comprobados con sus hashes/bytes. El nuevo [key-offsets.csv](key-offsets.csv) hace lo mismo para las siete propuestas y el componente MOVZX compacto.

## Sitios principales de esta investigación

| Revisión/dominio | Módulo | RVA | Instrucción o función | Estado |
|---|---|---:|---|---|
| v45, propuestas 1/2 | NTOSKRNL exacto del catálogo | `0xCAFB6` | `AND EAX,0FFFFh`, bytes `25 FF FF 00 00` | Equivalencia funcional probada; no integrado. |
| v45, propuestas 3/4 | NTKRNLMP exacto del catálogo | `0xCF8D4` | Misma eliminación redundante de máscara | Equivalencia funcional probada; no integrado. |
| v45, propuesta 5 | MSVCRT exacto del catálogo | `0x1BED` | `AND EDI,80000000h` | Equivalencia funcional probada; no integrado. |
| v45, propuestas 6/7 | MSVCRT WIN9XUPG | `0x4117` | Inicio de `XOR ECX,ECX; MOV CX,DX; AND ...` | La compactación cambia las fronteras; reabierta en máximo rendimiento. |
| v47, estricto | Misma MSVCRT | `0x4119` | `66 8B CA` → `0F B7 CA` | Tres bytes en ambos casos; el XOR previo permanece. Selección familia 3/UP en ejecución; bytes originales en disco. ISO no ensamblada. |
| v54, máximo rendimiento | Misma MSVCRT | `0x40DC` | Entrada del helper: `MOV DX,[ESP+4]`, 16 bits | Lectura original conservada. |
| v54 | Misma MSVCRT | `0x4117`, `0x4146` | Dos XOR eliminados | Solo componente aislado de laboratorio. |
| v54 | Misma MSVCRT | `0x4119` → `0x4117` | Primer MOV16 convertido en MOVZX | El AND posterior se desplaza; consultar el mapa completo. |
| v54 | Misma MSVCRT | `0x4148` → `0x4144` | Segundo MOV16 convertido en MOVZX | Remapeo acumulado de cuatro bytes. |
| v54 | Misma MSVCRT | `0x416D` → `0x4169` | RET compacto | Se conserva su acceso de pila de 32 bits. |
| v54, espacio libre | Misma MSVCRT | `[0x416A,0x416E)` | Cuatro bytes después del nuevo RET | Disponibles solo en este payload; cero bytes reutilizados. |
| v54 | Misma MSVCRT | `0x8496`–`0x84C3` | Bloques lejanos y saltos de retorno | Saltos recalculados; mapa exacto en component.json. |
| v55, continuación real | Misma MSVCRT | `0x4194` / `0x4199` | CALL del helper / `MOV ECX,[ESP+14h]; ADD ESP,4` | ADD define AF antes de consumirlo; prueba específica del llamador. |

MSVCRT fuente: SHA-256 `10b7483ac554b79c81c1039332a846bbd3e2ecac742b4de41e1dee56db900ffc`, base preferida `0x779F0000`. El CSV contiene los hashes específicos de los otros dos kernels. La transformación v47 no es un reemplazo permanente en el archivo fuente: su selector conserva el original para los demás perfiles.

No todas las coincidencias numéricas son referencias de código. En el análisis de v54 dos DWORD coincidían con colas de nombres de importación (`LCMapStringA` y `CompareStringA`), y otro era un desplazamiento de salto con significado distinto. La clasificación se conserva en `raw_coincidences_classified` del manifiesto.

## Catálogos por familia

| Archivo | Alcance |
|---|---|
| `documentation/history-v1-v26/sites-history.csv.gz` y `sites-unique.csv` | Sitios admitidos por los manifiestos de kernel y su evolución, con bytes e identidad. |
| `documentation/history-v1-v26/direct-patches.csv` | Modificaciones directas anteriores del loader/kernel/DLL. |
| `reports/direct-386-v31/offsets.csv` | Operación, instrucción original, desvío, helper, relocaciones, CPU y prueba. |
| `reports/cmpxchg-v32/offsets.csv` | Cobertura de CMPXCHG. |
| `reports/user-native-v33/offsets.csv` | Rutas nativas de usuario. |
| `reports/interlocked-v34/offsets.csv` | Kernel/drivers/usuario. |
| `reports/user-atomics-v35/offsets.csv` | Atomics de usuario. |
| `reports/fixed-cas-v36/offsets-reviewed.csv` | Constantes y revisión por sitio; la columna `applied` importa. |
| `installer-v41/graphics.json`, `installer-v43/encodings.json` | Payloads por hash, ventanas y selectores de las revisiones con ISO. |
| `reports/boolean-validation-v45/validation.json` | Siete propuestas y cuatro sitios únicos, consultas y resultados. |
| `installer-v47/movzx.json` | Guardas de todo el helper, selector, RVA de estado/flags/entrada y fuente exacta. |
| `reports/maxperf-v54/component.json` | Instrucciones antiguas/nuevas, mapa de RVA, bytes, referencias y rango disponible. |
| `reports/superopt-v55/catalog-final.json` y `.csv` | SSA, originales/alternativas, SMT, tamaños, mediciones y rechazos. |

Los catálogos de prefijos y LEA anteriores permanecen en `reports/operand-prefix-v48` a `reports/lea-sequences-v53`. Los resultados de búsqueda lineal se consultan como candidatos, nunca como autorización de escritura.

## Índice general de coordenadas

[offsets-evidence.jsonl.gz](offsets-evidence.jsonl.gz) contiene registros con `source`, `json_pointer`, contexto heredado y campos locales. Busca registros de RVA/offset/address declarados en los informes y manifiestos JSON, con fuentes listadas en [offset-sources.csv](offset-sources.csv). No convierte automáticamente direcciones ni afirma que todas sean código. Las tablas CSV especializadas y el historial anterior complementan este índice; los enormes inventarios lineales comprimidos se mantienen en sus archivos originales, no se expanden en una tabla nueva de parches.

Ejemplo de consulta desde PowerShell, usando solo Python:

```powershell
@'
import gzip,json
from pathlib import Path
p=Path(r'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\offsets-evidence.jsonl.gz')
with gzip.open(p,'rt',encoding='utf-8') as f:
    for line in f:
        row=json.loads(line)
        if '0x4117' in row['locations'].values():
            print(json.dumps(row,ensure_ascii=False))
'@ | python -
```

Para volver al objeto exacto, abrir `source` dentro del proyecto y seguir el JSON Pointer. Comprobar su SHA-256 en `evidence-index.csv`; si fue regenerado después de este corte, comparar con el historial y volver a comprobar identidad. Ningún índice sustituye la verificación de bytes en el binario antes de parchear.
