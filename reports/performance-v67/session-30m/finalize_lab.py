from validate import *
import csv,gzip
rows=[['4E8E9','XADD F',271,264,4.002,1.956,'6 divergent PDE fault frames'],['4E8E9','XADD S',271,266,4.002,None,'30 matched fault frames'],['64250','CAS',962,944,9.973,4.994,'conditional UP'],['AAB4B','XCHG',287,281,7.990,2.002,'private frame'],['24628','QPC MOV',4,3,0,0,'timing below threshold'],['24628','QPC PUSH',4,1,1.997,1.001,'EAX divergence'],['361EC','WIN32K',49,49,None,None,'DF=0'],['1D698','MDL',65,54,None,None,'length zero divergence']]
heads=['RVA','candidate','before','after','Am386_direct','DX2_direct','scope']
dump(D/'catalog.json',[dict(zip(heads,r),certified=0) for r in rows])
with (D/'catalog.csv').open('x',newline='') as f:csv.writer(f).writerows([heads]+rows)
queue=D.parent/'obligation-queue.json'
backup=D/'obligation-queue.prior.gz';backup.write_bytes(gzip.compress(queue.read_bytes(),mtime=0));assert gzip.decompress(backup.read_bytes())==queue.read_bytes()
j=read(queue);j['session_30m_20261212']=dict(report='SESSION-W2K-386-30MIN-FINAL.md',evidence='session-30m',integration=False,priority=['64250 and 4E8E9 S, Windows debug/recovery and concurrency','53DCD restore cause and INVLPG','AAB4B lifetime and fault composition','WIN32K DF, MDL zero length, QPC EAX'])
j['independent_analysis']='AAB4B conditional allocation and three snapshot checks pass. Actual RAM uses v41 XCHG. Full lifetime remains open.'
queue.write_text(json.dumps(j,indent=2)+'\n')
with (R/'INTERRUPTIONS.md').open('a',encoding='utf8') as f:f.write('\n\nSesión 30m del 12 de diciembre. El primer intento hotpit.py excedió la capacidad del payload antes del lanzamiento. hotpit_r2.py compartió cuatro secuencias. El checkpoint 20261212-session30-hot.json verifica el resultado. No se perdió ninguna ejecución PIT. Otros rechazos del instrumental figuran en compact y clock. Sin relanzar run22.\n')
sys.argv.append('save');main()
