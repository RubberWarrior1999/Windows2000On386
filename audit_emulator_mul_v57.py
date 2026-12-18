"""Freeze local v5.2 source identity and the actual emulator binary whitelist."""
import re,struct,subprocess
import performance_v57 as p

def main():
    root=p.R/'86box-v5.2-uart-src'
    git=lambda *args:subprocess.check_output(['git','-C',str(root),*args],text=True).strip()
    commit=git('rev-parse','HEAD');tag=git('describe','--tags','--exact-match');dirty=git('status','--porcelain')
    assert commit=='3b43627f38f8a5a5d9faa5a2640820d9be8b4663' and tag=='v5.2' and not dirty
    source=root/'src/cpu/x86_ops_misc.h';text=source.read_text();records=[]
    for name in ['opF7_l_a16','opF7_l_a32']:
        start=text.index(name+'(');pos=text.index('case 0x20: /*MUL EAX,l*/',start);end=text.index('case 0x28:',pos);case=text[pos:end]
        assert 'temp64 = (uint64_t) EAX * (uint64_t) dst;' in case
        assert 'EAX    = temp64 & 0xffffffff;' in case and 'EDX    = temp64 >> 32;' in case
        assert 'cpu_' not in case.split('flags_rebuild();')[0]
        records.append(dict(handler=name,first_line=text[:pos].count('\n')+1,last_line=text[:end].count('\n'),source=str(source),sha256=p.sha(source),code=case))
    exe=p.R/'emulator52/86Box.exe';other=p.R.parent/'nt4-386-audit/emulator52/86Box.exe';digest=p.sha(exe)
    assert digest==p.sha(other)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    data=exe.read_bytes();at=data.find(bytes.fromhex('bd04effe00000100'));version=struct.unpack_from('<13I',data,at)
    assert version[2:4]==(0x50002,8000)
    dispatch=root/'src/cpu/386_ops.h';assert 'opF7_l_a32' in dispatch.read_text()
    fallback=root/'src/codegen/codegen_ops_logic.h';body=fallback.read_text().split('ropF7_l(',1)[1]
    assert 'case 0x20' not in body.split('\n}',1)[0]
    p.dump(p.O/'emulator-MUL-source.json',dict(status='PASS_SOURCE_MODEL_HAS_NO_HISTORICAL_MUL_DEFECT',
        source_commit=commit,source_tag=tag,source_worktree_clean=True,source_handlers=records,
        dispatch=dict(path=str(dispatch),sha256=p.sha(dispatch)),dynarec_fallback=dict(path=str(fallback),sha256=p.sha(fallback),
            note='Legacy recompiler F7 translator does not translate MUL; profiles in scope disable dynamic recompilation.'),
        executable=dict(path=str(exe),sha256=digest,matching_runner=str(other),file_version='5.2.0.8000'),
        binary_source_binding='Same exact v5.2 release tag and executable version; no bit-reproducible rebuild is claimed. Runtime full diagnostic is tested independently on this exact executable.',
        specialized_admission='Only this executable SHA, interpreter mode and the five measured CPU configurations. Unknown hardware and emulator versions keep the original diagnostic.',
        source_model='Unsigned host64-bit multiplication with low/high halves assigned directly; no stepping-dependent arithmetic or injected 386-A0 error in either32-bit handler.',
        other_CPU_tests_exempted=False,ISO_changes=0))
    print('V57 MUL SOURCE PASS v5.2 exact tag, clean source; fixed executable SHA; unsigned64 multiplication has no historical defect branch')

if __name__=='__main__':main()
