"""Rooted priority blocks and broad all-image LEA-anchor sequence discovery."""
import collections,gzip,inspect,json
import lea_sequences_v53 as s
import audit_operand_prefixes_v48 as inv
v=s.v;O=s.O
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','shl','sal','shr','sar','imul','neg','and','or','xor','cmp','test','not'}
def pure(i):return i.mnemonic in ALLOWED and (i.mnemonic=='lea' or all(o.type!=v.d.X86_OP_MEM for o in i.operands))
def main():
    source=inspect.getsource(v.static_index);source=source[:source.index('    linear = d.Cs')]+source[source.index('    relocs = []'):]
    source=source.replace("and ' ' not in args","and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v53-priority-rooted-graph','exec'),ns)
    sources=json.loads((inv.O/'sources.json').read_text())['PE_modules'];priority=[r for r in sources if r['module'] in inv.PRIORITY]
    # All3209 modules have already had an independent entry/export/direct-root
    # scan. This broad discovery stage extends every497 proved LEA/MOV anchor
    # into its following pure-register instructions, without inventing roots.
    anchors=json.loads((v.R/'reports/lea-mov-v52/sites.json').read_text())['sites'];broad=[]
    for src in dict.fromkeys(x['source'] for x in anchors):
        p=v.d.pefile.PE(src,fast_load=True)
        for anchor in [x for x in anchors if x['source']==src]:
            start=anchor['rva'];ins=list(v.d.MD.disasm(p.get_data(start,80),start))[:5];run=[]
            for i in ins:
                if not pure(i):break
                run.append(i)
                if len(run)>=2:broad.append(dict(module=anchor['module'],source=src,source_sha256=anchor['source_sha256'],rva=start,
                    bytes=b''.join(bytes(x.bytes) for x in run).hex(),asm=[x.mnemonic+' '+x.op_str for x in run],
                    authority='First LEA rooted in whole-corpus pass; following starts still require rooted/entry/reference checks.',production_approved=False))
    v.dump(O/'all-image-anchor-discovery.json',dict(status='COMPLETE_DEFINED_ANCHOR_DISCOVERY',source_PE_modules=3209,
        rooted_LEA_inventory=807338,anchors=len(anchors),windows=broad,
        scope='All497 unconditional LEA/MOV anchors in the full known-root corpus, windows2..5. This is not every possible LEA-containing block in all binaries.',
        production_approved=0))
    results=[];sites=[];cache={};total_windows=0
    for row in priority:
        p=v.d.pefile.PE(row['path'],fast_load=True);p.parse_data_directories(directories=[0,1,5])
        graph,bad,data,unknown,targets,relocs=ns['static_index'](p,row['sha256']);incoming=set(targets)
        for at,(n,op,args) in graph.items():
            if op.startswith(('j','loop','call')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']):incoming.add(int(args,16))
        selected=collections.Counter();seen=set();matches=0;proven=0;examined=0
        for start in sorted(graph):
            ins=[];at=start
            for k in range(5):
                if at not in graph:break
                i=next(v.d.MD.disasm(p.get_data(at,graph[at][0]),at))
                if not pure(i):break
                ins.append(i);at+=i.size
                if len(ins)<2 or not any(x.mnemonic=='lea' for x in ins):continue
                matches+=1;total_windows+=1
                blob=b''.join(bytes(x.bytes) for x in ins)
                family='+'.join(x.mnemonic for x in ins);key=(family,tuple(x.operands[0].size for x in ins))
                if selected[key]>=1 or examined>=32 or blob in seen:continue
                try:s.execute(blob)
                except (ValueError,s.z.Z3Exception):continue
                selected[key]+=1;seen.add(blob);examined+=1
                if blob not in cache:cache[blob]=s.synthesize(blob,limit=8)
                alts=cache[blob]
                if not alts:continue
                proven+=1;site=dict(module=row['module'],source=row['path'],source_sha256=row['sha256'],rva=start,
                    original=blob.hex(),asm=[x.mnemonic+' '+x.op_str for x in ins],alternatives=alts,rooted_instructions=True,
                    ambiguous=any(x.address in bad for x in ins),known_interior_entries=sorted(x for x in incoming if start<x<at),
                    unresolved_indirect_jumps=len(unknown),relocation_overlap=[x for x in relocs if x<at and x+4>start],
                    shared_media_locations=row['locations'],production_approved=False,
                    release='Boundary proof, all entries/references, relocation transport, exact exceptions, CPU costs and Windows execution are independent mandatory gates.')
                sites.append(site)
        results.append(dict(module=row['module'],sha256=row['sha256'],rooted_LEA_windows=matches,
            bounded_diverse_windows_synthesized=examined,windows_with_endpoint_or_boundary_proof=proven))
        v.dump(O/'sites-progress.json',dict(modules=results,sites=sites,completed=len(results),total=len(priority)))
        print('REAL SEQUENCES',row['module'],matches,examined,proven,flush=True)
    v.dump(O/'sites.json',dict(status='COMPLETE_BOUNDED_PRIORITY_SEMANTIC_SEARCH',modules=results,sites=sites,
        known_rooted_windows=total_windows,max_window_instructions=5,max_diverse_synthesized_windows_per_image=32,
        exact_duplicate_raw_blocks_share_proofs=True,
        scope='All priority known-root windows enumerated; one representative per mnemonic/width family, at most32 per image, is synthesized. Unmodeled/indirect/legacy-mode conditions are never waived.',
        all_binary_discovery='all-image-anchor-discovery.json; broader than priority but explicitly limited to prior proved anchors.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
