"""Connect the complete WORD-domain proof to the actual public query path."""
import hashlib,json
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT
from portable_arithmetic_proofs_v56 import dependency


def main():
    folder=OUT/'msvcrt-contract-r2';contract=json.loads((folder/'contract.json').read_text())
    original=Path(contract['source']);alternative=Path(contract['alternative'])
    assert sha(original)==contract['source_SHA256'] and sha(alternative)==contract['alternative_SHA256']
    assert contract['domain_satisfiable'] and contract['unrestricted_input_word_bits']==16 and contract['caller_all_six_arithmetic_flags_equal']
    assert all(q['result']==q['expected'] for q in contract['queries'])
    pe=dependency('pefile').PE(str(original));alt=dependency('pefile').PE(str(alternative))
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    controlfp=bytes.fromhex('8b4424088b4c240425fffff7ff5051e80400000083c408c3')
    control87=bytes.fromhex('83ec04569bd97c24068b44240650e843ffffff8b4c241483c404')
    assert pe.get_data(0x416e,len(controlfp))==alt.get_data(0x416e,len(controlfp))==controlfp
    assert pe.get_data(0x4186,len(control87))==alt.get_data(0x4186,len(control87))==control87
    exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert exports['_controlfp']==0x416e and exports['_control87']==0x4186
    rows=[dict(RVA=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
          for i in md.disasm(controlfp+control87,0x416e)]
    calls=[(r['RVA'],r['operands']) for r in rows if r['mnemonic']=='call']
    assert calls==[(0x417d,'0x4186'),(0x4194,'0x40dc')]
    assert not any(r['mnemonic'].startswith('j') for r in rows)
    result=dict(status='PUBLIC_CONTROLFP_QUERY_ALWAYS_REACHES_CERTIFIED_HELPER',
        source_SHA256=sha(original),alternative_SHA256=sha(alternative),contract_SHA256=sha(folder/'contract.json'),
        source_script_SHA256=sha(Path(__file__)),instructions=rows,
        relation='Export_controlfp unconditionally calls_control87; FNSTCW supplies its real WORD; call40DC is unconditional; the exact certified MOV/ADD continuation follows',
        input_applicability='All65536 WORD values already covered, hence every hardware control word is in the feasible proved domain; no selected fixture value is assumed',
        unchanged_following_function_SHA256=hashlib.sha256(pe.get_data(0x4199,0x41c5-0x4199)).hexdigest(),
        native_cost_pending=True,system_MSVCRT_replacement_approved=False,
        scope='Exact private WIN9XUPG image; actual loader, x87 functional tests and cost remain separate gates')
    assert pe.get_data(0x4199,0x41c5-0x4199)==alt.get_data(0x4199,0x41c5-0x4199)
    (folder/'public-api-applicability.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True)


if __name__=='__main__':main()
