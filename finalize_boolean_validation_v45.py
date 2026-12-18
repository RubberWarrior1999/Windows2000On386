"""Consolidate frozen symbolic, emulator, exact-media and native evidence."""
import json
import validate_boolean_candidates_v45 as v


def main():
    out = v.OUT
    report = json.loads((out / 'validation.json').read_text())
    native = json.loads((out / 'native-windows-result.json').read_text())
    assert native['status'] == 'PASS' and native['proposals'] == 7
    assert native['differential_cases'] == 4480 and native['continuous_fault_cases'] == 2240
    assert v.sha_file(native['source']) == native['source_sha256']
    assert v.sha_file(out / 'native-windows.exe') == native['exe_sha256']
    source = v.Path(native['source']).read_text()
    frozen = v.candidates()
    for c, row in zip(frozen, report['proposals'], strict=True):
        assert c['id'] == row['id'] and c['old_bytes'] == row['old_bytes']
        assert c['new_bytes'] == row['proposed_bytes']
        guard = b''.join(bytes.fromhex(g['bytes']) for g in c['flag_proof']['instructions'])
        old = bytes.fromhex(c['old_bytes'])
        new = bytes.fromhex(c['new_bytes'])
        for name, raw in [('old', old+guard), ('new', new+b'\x90'*(len(old)-len(new))+guard)]:
            declaration = 'static const unsigned char %s%d[]={%s};' % (
                name, c['id'], ','.join(str(b) for b in raw))
            assert declaration in source, 'Native result does not cover exact proposal bytes'
        assert v.sha_file(row['source']) == row['source_sha256']
        assert v.sha_file(row['proof']['query']) == row['proof']['sha256']
        row['native_execution'] = dict(status='PASS', comparisons=640,
                                      continuous_fault_cases=320,
                                      exact_test_arrays_verified=True,
                                      Windows_host_not_Windows2000_guest=True)
        row['deployment_blockers'] = [x for x in row['deployment_blockers'] if not x.startswith('Continuous fault')]
    iso = report['exact_v43_media']
    assert v.sha_file(iso['iso']) == iso['iso_sha256']
    discrepancy_path = out / 'emulator-discrepancy.json'
    discrepancy = json.loads(discrepancy_path.read_text())
    discrepancy.update(status='EMULATOR_DISCREPANCY_NATIVE_HOST_CHECK_PASSED',
                       continuous_host_contexts_match=True,
                       native_evidence=str(out / 'native-windows-result.json'),
                       resolution='Native host validates continuous fault contexts. Keep the original Unicorn discrepancy; do not use the failing continuous emulator test as evidence.',
                       Windows2000_guest_still_pending=True)
    v.dump(discrepancy_path, discrepancy)
    report.update(status='FUNCTIONAL_VALIDATION_COMPLETE_FOUR_UNIQUE_SITES_NOT_INTEGRATED',
                  native_windows=native, continuous_fault_stream_gate='NATIVE_HOST_PASS_GUEST_PENDING',
                  native_test_bytes_cross_checked_against_all_seven=True,
                  total_execution_comparisons=report['differential_cases']+native['differential_cases'])
    v.dump(out / 'validation.json', report)
    lines = ['# Validación de las siete propuestas booleanas', '',
             'Las siete propuestas pasan la equivalencia funcional y las pruebas nativas. '
             'Corresponden a cuatro sitios únicos. Ninguna queda aprobada para integrar en la ISO con la disposición actual.', '',
             '| Propuestas | Módulo | RVA | Eliminación redundante | Ahorro teórico |',
             '|---|---|---|---|---|']
    for site in report['unique_sites']:
        lines.append('| %s | %s | `0x%X` | `%s` | %d bytes |' % (
            ', '.join(map(str, site['proposals'])), site['module'], site['rva'],
            site['asm'], site['saving_if_compacted']))
    lines += ['', '## Equivalencia y flags', '',
              'Siete consultas SMT independientes (UNSAT) cubren todos los valores de los ocho '
              'registros y los seis flags aritméticos. Los flags indefinidos no se suponen iguales: '
              'se incluye la continuación original hasta ADD o CMP cuando hace falta. '
              'Las versiones antigua y propuesta usan exactamente los bytes del análisis congelado.', '',
              '## Ejecución y fallos de memoria', '',
              'Pasaron 4.480 comparaciones emuladas y 4.480 comparaciones nativas en el Windows '
              'anfitrión (8.960 invocaciones nativas). Las nativas incluyen 2.240 comparaciones '
              'de excepciones continuas, con todos los registros, EFLAGS y el PC del fallo '
              'recuperados de los contextos VEH. Se comprobaron 29 entradas en límites originales '
              'de instrucción mediante una disposición de laboratorio que conserva offsets.', '',
              'La primera prueba continua en Unicorn 2.1.4 mostró una discrepancia de CF '
              '(0x286 frente a 0x287). Se conservó la evidencia; las pruebas nativas continuas '
              'sí coinciden. Las pruebas emuladas de fallo materializan el estado en el final '
              'del bloque antes de inyectar la carga fallida y no se presentan como prueba '
              'continua. No se han ejecutado estas modificaciones dentro de Windows 2000 ni '
              'en hardware 386. Tampoco se igualan contextos de depuración paso a paso.', '',
              '## Binarios y referencias', '',
              'Se verificó por SHA-256 la ISO v43 y cinco copias exactas de los payloads: '
              'NTOSKRNL y NTKRNLMP sueltos y dentro de SP4.CAB, y MSVCRT en I386/WIN9XUPG. '
              'Se revisaron código alcanzable, ambigüedades, saltos y entradas conocidas, '
              'relocaciones, datos PE, páginas y solapamientos con parches existentes. '
              'La aprobación funcional de esa MSVCRT no se traslada a otras variantes.', '',
              '## Dictamen de integración', '',
              'El ahorro teórico conjunto es de 18 bytes, descontando tres propuestas '
              'solapadas. No son bytes libres disponibles. Compactar mueve las instrucciones '
              'posteriores; rellenar conserva offsets pero añade instrucciones ejecutadas. '
              'Los NOP usados en las pruebas son una herramienta de validación, no una '
              'optimización aprobada ni una prueba de mejora de rendimiento.', '',
              'Para integrar queda por resolver una disposición útil con sus referencias, '
              'preservar la ruta original en 486 y superiores mediante la selección de CPU, '
              'medir beneficio en 386 y validar la ejecución en Windows 2000. Por ello se '
              'conserva la ISO v43: ninguna ISO, binario fuente ni VM fue modificada.', '',
              '## Reproducción', '',
              'Desde la carpeta del proyecto, ejecutar en este orden:', '',
              '```powershell', 'python validate_boolean_candidates_v45.py',
              'python native_boolean_validation_v45.py',
              'python finalize_boolean_validation_v45.py', '```', '']
    (out / 'RESULTADO-ES.md').write_text('\n'.join(lines), encoding='utf-8')
    print(json.dumps(dict(status=report['status'], proposals=report['proposals_checked'],
                          unique_sites=report['unique_site_count'],
                          SMT_proofs=report['independent_SMT_proofs'],
                          execution_comparisons=report['total_execution_comparisons'],
                          native_continuous_fault_cases=native['continuous_fault_cases'],
                          approved_for_ISO_integration=report['approved_for_ISO_integration'],
                          ISO_unchanged=True), indent=2))


if __name__ == '__main__':
    main()
