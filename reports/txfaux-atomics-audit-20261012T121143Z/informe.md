# Auditoría de atómicos de TxfAux.dll

SHA256: `2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4`.

Candidatos: 169. Clasificación: {'validated-code-boundary': 159, 'excluded-data-or-conflicting-boundary': 10}.
Instrucciones con límite de código validado: {'lock cmpxchg': 25, 'lock xadd': 134}.
Sitios con relocaciones en la instrucción: 0; formas no soportadas por el colector actual: 0; cubiertos por v17: 0.

Los RVA 0xc060 (dllhost, Dr. Watson) y 0xcb45 (MSDTC, RAM) tienen evidencia de ejecución. svchost mostró 0x6de8cb45, pero su contexto completo no se recuperó.

Se combinaron barrido lineal, búsqueda independiente de opcodes, recorridos desde entrada/exportaciones, referencias a código con relocaciones y prólogos MSVC. Los opcodes sin LOCK que comienzan dentro de una instrucción con LOCK no se cuentan dos veces; los alias se preservan en audit.json.

validated-not-applied.json es material revisado para construir y probar una futura iteración; no se añadió al constructor ni se modificó la VM.

## Sitios

| RVA | Dirección preferida | Bytes | Instrucción | Clasificación |
|---|---|---|---|---|
| 0x9f40 | 0x6de89f40 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xb8cd | 0x6de8b8cd | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xb9b2 | 0x6de8b9b2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xb9e3 | 0x6de8b9e3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xba30 | 0x6de8ba30 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbac5 | 0x6de8bac5 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbae4 | 0x6de8bae4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbcdf | 0x6de8bcdf | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbd22 | 0x6de8bd22 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbd3f | 0x6de8bd3f | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbd56 | 0x6de8bd56 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbd7c | 0x6de8bd7c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xbf25 | 0x6de8bf25 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xbf69 | 0x6de8bf69 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc060 | 0x6de8c060 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xc091 | 0x6de8c091 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc0f9 | 0x6de8c0f9 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xc134 | 0x6de8c134 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc149 | 0x6de8c149 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc169 | 0x6de8c169 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc1b3 | 0x6de8c1b3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc354 | 0x6de8c354 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc3c8 | 0x6de8c3c8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc3e9 | 0x6de8c3e9 | `f0f00fc101` | `lock xadd dword ptr [ecx], eax` | excluded-data-or-conflicting-boundary |
| 0xc3ea | 0x6de8c3ea | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc571 | 0x6de8c571 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xc5fa | 0x6de8c5fa | `f0f00fc101` | `lock xadd dword ptr [ecx], eax` | excluded-data-or-conflicting-boundary |
| 0xc5fb | 0x6de8c5fb | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xca86 | 0x6de8ca86 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xcb45 | 0x6de8cb45 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xcb89 | 0x6de8cb89 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xd6d8 | 0x6de8d6d8 | `0fc1e3` | `xadd ebx, esp` | excluded-data-or-conflicting-boundary |
| 0xf3a4 | 0x6de8f3a4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf3c6 | 0x6de8f3c6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf812 | 0x6de8f812 | `f0f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | excluded-data-or-conflicting-boundary |
| 0xf813 | 0x6de8f813 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xf839 | 0x6de8f839 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf8c2 | 0x6de8f8c2 | `f0f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | excluded-data-or-conflicting-boundary |
| 0xf8c3 | 0x6de8f8c3 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xf8ef | 0x6de8f8ef | `f0f00fc101` | `lock xadd dword ptr [ecx], eax` | excluded-data-or-conflicting-boundary |
| 0xf8f0 | 0x6de8f8f0 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf913 | 0x6de8f913 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf93b | 0x6de8f93b | `f0f00fc101` | `lock xadd dword ptr [ecx], eax` | excluded-data-or-conflicting-boundary |
| 0xf93c | 0x6de8f93c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf984 | 0x6de8f984 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xf9e2 | 0x6de8f9e2 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xfa0f | 0x6de8fa0f | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xfad6 | 0x6de8fad6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xfc02 | 0x6de8fc02 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xfc39 | 0x6de8fc39 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0xfc63 | 0x6de8fc63 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xfcbe | 0x6de8fcbe | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xff54 | 0x6de8ff54 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0xff75 | 0x6de8ff75 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10159 | 0x6de90159 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x101fc | 0x6de901fc | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x10228 | 0x6de90228 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x1024e | 0x6de9024e | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10285 | 0x6de90285 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10579 | 0x6de90579 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x105a5 | 0x6de905a5 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x105cb | 0x6de905cb | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x105f4 | 0x6de905f4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10a04 | 0x6de90a04 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10a2c | 0x6de90a2c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10ab8 | 0x6de90ab8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10af2 | 0x6de90af2 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x10b1c | 0x6de90b1c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x10bca | 0x6de90bca | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x1101d | 0x6de9101d | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x11193 | 0x6de91193 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x111c2 | 0x6de911c2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x111ea | 0x6de911ea | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x1123e | 0x6de9123e | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x1130a | 0x6de9130a | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x113b4 | 0x6de913b4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x11794 | 0x6de91794 | `f0f00fc101` | `lock xadd dword ptr [ecx], eax` | excluded-data-or-conflicting-boundary |
| 0x11795 | 0x6de91795 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x127c4 | 0x6de927c4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x127e6 | 0x6de927e6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x13574 | 0x6de93574 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x13596 | 0x6de93596 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x143d1 | 0x6de943d1 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x184a9 | 0x6de984a9 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x184d9 | 0x6de984d9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x1850c | 0x6de9850c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x18560 | 0x6de98560 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x18664 | 0x6de98664 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x1872f | 0x6de9872f | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x18ac5 | 0x6de98ac5 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x18c48 | 0x6de98c48 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x18d40 | 0x6de98d40 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x18d69 | 0x6de98d69 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x18d92 | 0x6de98d92 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x190b5 | 0x6de990b5 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x19238 | 0x6de99238 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x19330 | 0x6de99330 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x19359 | 0x6de99359 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x19382 | 0x6de99382 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x198ad | 0x6de998ad | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x19966 | 0x6de99966 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x199d3 | 0x6de999d3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x19e27 | 0x6de99e27 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x19e7e | 0x6de99e7e | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x29180 | 0x6dea9180 | `0fc1e9` | `xadd ecx, ebp` | excluded-data-or-conflicting-boundary |
| 0x29a24 | 0x6dea9a24 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x29a45 | 0x6dea9a45 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2a144 | 0x6deaa144 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2a165 | 0x6deaa165 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2a834 | 0x6deaa834 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2a855 | 0x6deaa855 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2ab04 | 0x6deaab04 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2ab24 | 0x6deaab24 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c245 | 0x6deac245 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c40c | 0x6deac40c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c523 | 0x6deac523 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c57b | 0x6deac57b | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x2c5b0 | 0x6deac5b0 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c5d9 | 0x6deac5d9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2c615 | 0x6deac615 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2ccd4 | 0x6deaccd4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2cd04 | 0x6deacd04 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x2cd34 | 0x6deacd34 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2cd59 | 0x6deacd59 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2cdae | 0x6deacdae | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x2cf74 | 0x6deacf74 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x2d071 | 0x6dead071 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x328d4 | 0x6deb28d4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x328f5 | 0x6deb28f5 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x33028 | 0x6deb3028 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x33062 | 0x6deb3062 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |
| 0x3308c | 0x6deb308c | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3313a | 0x6deb313a | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x37a32 | 0x6deb7a32 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x37a52 | 0x6deb7a52 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x381f2 | 0x6deb81f2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x38212 | 0x6deb8212 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3832b | 0x6deb832b | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3ec8a | 0x6debec8a | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3ed39 | 0x6debed39 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3f789 | 0x6debf789 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3f81b | 0x6debf81b | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3f9f4 | 0x6debf9f4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3fa15 | 0x6debfa15 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3fac4 | 0x6debfac4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x3fae5 | 0x6debfae5 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x4158e | 0x6dec158e | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x415ee | 0x6dec15ee | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x4164d | 0x6dec164d | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x416c1 | 0x6dec16c1 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x421ab | 0x6dec21ab | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x421c3 | 0x6dec21c3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x424d8 | 0x6dec24d8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x424f3 | 0x6dec24f3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x425b2 | 0x6dec25b2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x426af | 0x6dec26af | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x42828 | 0x6dec2828 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x42843 | 0x6dec2843 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x42b6d | 0x6dec2b6d | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x4314a | 0x6dec314a | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x43165 | 0x6dec3165 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x431cd | 0x6dec31cd | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x431ed | 0x6dec31ed | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x43253 | 0x6dec3253 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x43277 | 0x6dec3277 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x43604 | 0x6dec3604 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x437b4 | 0x6dec37b4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | validated-code-boundary |
| 0x4440e | 0x6dec440e | `0fc1e9` | `xadd ecx, ebp` | excluded-data-or-conflicting-boundary |
| 0x4dfab | 0x6decdfab | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | validated-code-boundary |

## Límites

- Static code boundaries do not prove every path executes or a complete dynamic call graph.
- Relocated pointers and MSVC prologues provide supporting static evidence, not independent runtime proof.
- No execution tests of newly admitted sites or new shim build were performed in this audit.
- Only the exact installed TXFAUX image was audited; another hash requires its own audit.
- Current shim form acceptance does not by itself establish memory, flag or atomicity correctness.
