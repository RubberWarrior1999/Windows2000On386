"""Meaningful regression tests use only synthetic data, never OS media."""
from pathlib import Path
import gzip,io,json,os,struct,sys,tempfile,threading,time,unittest
from unittest import mock
from w2k386 import cabinet,fdi,media,patching,recipe
from w2k386.util import sha,write_json,digest
APP=Path(__file__).resolve().parent
def create_cab(path,items):
    raw=b'';table=b''
    for name,data in items:
        table+=struct.pack('<II4H',len(data),len(raw),0,0x5821,0x6000,0x20)+name.encode()+b'\0';raw+=data
    blocks=[cabinet.data_block(p,n) for p,n in cabinet.compress(raw)]
    start=44+len(table);header=b'MSCF'+struct.pack('<5I',0,start+sum(map(len,blocks)),0,44,0)+bytes([3,1])+struct.pack('<5H',1,len(items),0,732,0)
    path.write_bytes(header+struct.pack('<IHH',start,len(blocks),1)+table+b''.join(blocks))

class Recipes(unittest.TestCase):
    def setUp(self):
        self.old=b'ABCDEF';self.new=b'ABXYZEF'
        self.r=dict(schema=1,input_bytes=6,input_sha256=sha(self.old),output_bytes=7,output_sha256=sha(self.new),operations=[dict(copy=[0,2]),dict(data=b'XYZ'.hex()),dict(copy=[4,2])])
    def test_copy_insert_and_reject_wrong_input(self):
        self.assertEqual(recipe.apply(self.old,self.r),self.new)
        with self.assertRaises(ValueError):recipe.apply(b'abcdef',self.r)
    def test_reject_out_of_range_and_output_corruption(self):
        for op in [dict(copy=[5,9]),dict(copy=[-1,1]),dict(data='ff'*8),dict(delete=[1,2])]:
            with self.assertRaises(ValueError):recipe.apply(self.old,{**self.r,'operations':[op]})
    def test_profile_recipe_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            app=Path(d);p=app/'recipe.gz';p.write_bytes(gzip.compress(json.dumps(self.r).encode(),mtime=0))
            row=dict(location='/i386/A.EX_;1',target_sha256=sha(self.new),inputs=[dict(sha256=sha(self.old),recipe='recipe.gz',recipe_sha256=digest(p))])
            r=patching.Rules(app,dict(components=[row]));self.assertEqual(r.apply('/I386/A.EX_',self.old),self.new);r.finish()
            p.write_bytes(b'bad')
            with self.assertRaises(ValueError):patching.Rules(app,dict(components=[row])).apply(row['location'],self.old)

class NormalBoot(unittest.TestCase):
    def test_stock_textmode_setup_and_installed_boot_ini_have_separate_scopes(self):
        stock=b'[SetupData]\r\nOsLoadOptions = "/fastdetect /noguiboot /nodebug"\r\n'
        self.assertEqual(patching.normalize_setup(stock,setup_boot=True),(stock,[]))
        boot=b'[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINNT="Windows /NOGUIBOOT label" /fastdetect /NOGUIBOOT /BASEVIDEO\r\n'
        new,changes=patching.normalize_setup(boot)
        self.assertIn(b'"Windows /NOGUIBOOT label"',new);self.assertNotIn(b'/BASEVIDEO',new)
        self.assertEqual(new.count(b'/NOGUIBOOT'),1);self.assertEqual(len(changes),1)
    def test_normal_flags_preserve_security_and_16bpp(self):
        text='[SetupData]\r\nOsLoadOptions = "/fastdetect /NOGUIBOOT /BASEVIDEO /KERNEL=test.exe"\r\n[Display]\r\nBitsPerPel=16\r\nSFCDisable=0\r\nDriverSigningPolicy=Warn\r\n'
        for enc,bom in [('cp1252',b''),('utf-16le',b'\xff\xfe'),('utf8',b'\xef\xbb\xbf')]:
            new,changes=patching.normalize_setup(bom+text.encode(enc));decoded=new[len(bom):].decode(enc)
            self.assertNotIn('/NOGUIBOOT',decoded);self.assertNotIn('/BASEVIDEO',decoded)
            for keep in ['BitsPerPel=16','SFCDisable=0','DriverSigningPolicy=Warn','/KERNEL=test.exe']:self.assertIn(keep,decoded)
            self.assertEqual(new[:len(bom)],bom);self.assertEqual(len(changes),1)
    def test_remove_only_forced_4bpp(self):
        new,changes=patching.normalize_setup(b'[Display]\r\nBitsPerPel=4\r\n[Other]\r\nBitsPerPel=4\r\n')
        self.assertEqual(len(changes),1);self.assertEqual(new.count(b'BitsPerPel=4'),1)
    def test_unmodified_default_is_byte_exact(self):
        data=b'[SetupData]\r\nOsLoadOptions="/fastdetect"\r\n[Display]\r\nBitsPerPel=32\r\n'
        self.assertEqual(patching.normalize_setup(data),(data,[]))

class NativeCabinet(unittest.TestCase):
    def test_historical_hash_prefixed_member_is_normalized_without_changing_data(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);source=d/'FILE.DL_';data=b'known profile-bound payload'*4000
            create_cab(source,[('80af01f8079a3393-file.dll',data)])
            before=digest(source);decoded,meta=patching.unpack_single(source,d/'unpack','file.dll')
            target=patching.pack_single(meta,decoded,d/'new.dl_',d/'checked',name='file.dll')
            actual,after=patching.unpack_single(target,d/'final','file.dll')
            self.assertEqual(actual,data);self.assertEqual(after['entries'][0]['name'],'file.dll');self.assertEqual(digest(source),before)
    def test_single_cab_preserves_metadata_and_complete_native_readback(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);original=d/'FILE.DL_';create_cab(original,[('File.dll',b'A'*90000)])
            data,meta=patching.unpack_single(original,d/'original','file.dll')
            self.assertEqual(data,b'A'*90000)
            target=patching.pack_single(meta,data+b'new',d/'patched.dl_',d/'checked')
            actual,_=patching.unpack_single(target,d/'final','file.dll');self.assertEqual(actual,data+b'new')
    def test_member_growth_all_readback_metadata_and_unicode(self):
        with tempfile.TemporaryDirectory(prefix='w2k-\u6d4b\u8bd5-') as d:
            d=Path(d);p=d/'TEST.CAB';first=b'A'*40000+b'abc';second=bytes(range(256))*320
            create_cab(p,[('FIRST.DLL',first),('SECOND.SYS',second)])
            original_hash=digest(p);r=fdi.extract(p,d/'read',['FIRST.DLL','SECOND.SYS'])
            self.assertTrue(r['Microsoft_FDICopy_success'],r);self.assertFalse(r['callback_errors'],r)
            self.assertEqual((d/'read'/'SECOND.SYS').read_bytes(),second)
            class Rules:
                def apply(self,location,data):return data+b'growth'*101 if location.lower().endswith('|first.dll') else data
            target,report=patching.rebuild_cab(p,'/I386/TEST.CAB',Rules(),d/'rebuilt',lambda s:None,lambda n:None)
            self.assertTrue(report['member_metadata_preserved']);self.assertEqual(report['members_verified'],2)
            memory=fdi.extract(target,d/'memory',['FIRST.DLL','SECOND.SYS'],mode='memory')
            self.assertEqual(memory['_data']['SECOND.SYS'],second)
            self.assertEqual(memory['_data']['FIRST.DLL'],first+b'growth'*101)
            hashed=json.loads((d/'rebuilt/rebuilt-FDI.json').read_text(encoding='utf8'))
            self.assertEqual({e['name']:e['sha256'] for e in hashed['extracted']},{n:sha(b) for n,b in memory['_data'].items()})
            self.assertEqual(list((d/'rebuilt/verified').iterdir()),[])
            self.assertEqual(digest(p),original_hash)

class BootableISO(unittest.TestCase):
    def test_noemulation_and_both_namespace_aliases(self):
        import pycdlib
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);source=d/'source.iso';boot=(b'NT synthetic boot'*200)[:2048].ljust(2048,b'\0');payload=b'source bytes'*500
            cd=pycdlib.PyCdlib();cd.new(interchange_level=4,joliet=3,vol_ident='TEST_W2K')
            cd.add_directory(iso_path='/I386',joliet_path='/i386')
            cd.add_directory(iso_path='/$OEM$',joliet_path='/$OEM$')
            cd.add_directory(iso_path='/DIRECT~1',joliet_path='/direct name')
            cd.add_directory(iso_path='/DIRECT~1/MQC.QUE',joliet_path='/direct name/MQC.QUE')
            cd.add_fp(io.BytesIO(b'NT naming'),9,iso_path='/$OEM$/TEST~1.TXT;1',joliet_path='/$OEM$/test alias.txt')
            cd.add_fp(io.BytesIO(payload),len(payload),iso_path='/I386/TEST.DLL;1',joliet_path='/i386/test.dll')
            cd.add_hard_link(iso_old_path='/I386/TEST.DLL;1',joliet_new_path='/i386/Second Alias.dll')
            cd.add_fp(io.BytesIO(boot),len(boot),iso_path='/BOOT.BIN;1',joliet_path='/boot.bin')
            cd.add_eltorito('/BOOT.BIN;1',media_name='noemul',bootcatfile='/BOOT.CAT;1',joliet_bootcatfile='/boot.cat',boot_load_size=4)
            cd.write(str(source));cd.close();source_hash=digest(source);work=d/'work';work.mkdir()
            m=media.snapshot(source,work,dict(cabinet_directory='I386',boot=dict(media=0,bytes=2048,sha256=sha(boot),load_segment=0,load_sectors=4)),lambda s:None)
            changed=work/'new.dll';changed.write_bytes(payload+b'patched');output=d/'new.iso'
            report=media.master(m,{'/I386/TEST.DLL;1':changed},work,output,1797465600,lambda s:None)
            self.assertTrue(report['all_payloads_verified']);self.assertTrue(report['boot_image_exact'])
            cd=pycdlib.PyCdlib();cd.open(str(output))
            try:
                for path in ['/i386/test.dll','/i386/Second Alias.dll']:
                    out=io.BytesIO();cd.get_file_from_iso_fp(out,joliet_path=path);self.assertEqual(out.getvalue(),changed.read_bytes())
            finally:cd.close()
            self.assertEqual(digest(source),source_hash)
            with self.assertRaises(ValueError):media.master(m,{},work,output,1797465600,lambda s:None)
            cancelled=d/'cancelled.iso'
            def reject(n):raise ValueError('storage gate')
            with self.assertRaises(ValueError):media.master(m,{},work,cancelled,1797465600,lambda s:None,reject)
            self.assertFalse(cancelled.exists());self.assertFalse(cancelled.with_suffix('.iso.partial').exists())
            from w2k386.engine import resume_master
            app=d/'app';(app/'profiles').mkdir(parents=True);write_json(app/'profiles/w2k386.json',{})
            cp=dict(format='windows2000on386-master-v1',source=dict(path=str(source),bytes=source.stat().st_size,sha256=source_hash),profile_sha256=digest(app/'profiles/w2k386.json'),source_map=dict(path='SOURCE-MAP.json',bytes=(work/'SOURCE-MAP.json').stat().st_size,sha256=digest(work/'SOURCE-MAP.json')),boot=m['boot'],overrides={'/I386/TEST.DLL;1':dict(path='new.dll',bytes=changed.stat().st_size,sha256=digest(changed))},epoch=1797465600)
            write_json(work/'MASTER-INPUTS.json',cp)
            resumed=d/'resumed.iso';result=resume_master(app,work,resumed,lambda s:None,reserve_gib=0)
            self.assertEqual(result['sha256'],report['sha256']);self.assertFalse((work/'MASTER.lock').exists())
            changed.write_bytes(b'corrupt')
            with self.assertRaises(ValueError):resume_master(app,work,d/'rejected.iso',lambda s:None,reserve_gib=0)
            self.assertFalse((d/'rejected.iso').exists())

class Preflight(unittest.TestCase):
    def test_unknown_source_rejected_without_creating_workspace(self):
        from w2k386.engine import Builder
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);app=d/'app';(app/'profiles').mkdir(parents=True)
            write_json(app/'profiles/w2k386.json',dict(format='windows2000on386-profile-v1',sources=[dict(bytes=3,sha256=sha(b'abc'))]))
            source=d/'unknown.iso';source.write_bytes(b'xyz');original=digest(source)
            with self.assertRaisesRegex(ValueError,'ISO no compatible'):Builder(app,source,d/'work',d/'out.iso',log=lambda s:None,reserve_gib=0)
            self.assertFalse((d/'work').exists());self.assertFalse((d/'out.iso').exists());self.assertEqual(digest(source),original)

class Automatic(unittest.TestCase):
    def fixture(self,root):
        import pycdlib
        root=Path(root);app=root/'app';(app/'profiles').mkdir(parents=True);(app/'patches').mkdir()
        source=root/'original.iso';old=b'ABCDEF';new=b'ABXYZEF';boot=b'Own synthetic boot'.ljust(2048,b'\0')
        cd=pycdlib.PyCdlib();cd.new(interchange_level=4,joliet=3,vol_ident='AUTO_TEST')
        cd.add_directory(iso_path='/I386',joliet_path='/I386')
        cd.add_fp(io.BytesIO(old),len(old),iso_path='/I386/TEST.DLL;1',joliet_path='/I386/TEST.DLL')
        cd.add_fp(io.BytesIO(boot),len(boot),iso_path='/BOOT.BIN;1',joliet_path='/BOOT.BIN')
        cd.add_eltorito('/BOOT.BIN;1',media_name='noemul',bootcatfile='/BOOT.CAT;1',joliet_bootcatfile='/BOOT.CAT',boot_load_size=4)
        cd.write(str(source));cd.close()
        patch=dict(schema=1,input_bytes=len(old),input_sha256=sha(old),output_bytes=len(new),output_sha256=sha(new),operations=[dict(copy=[0,2]),dict(data=b'XYZ'.hex()),dict(copy=[4,2])])
        blob=gzip.compress(json.dumps(patch).encode());(app/'patches/test.json.gz').write_bytes(blob)
        row=dict(location='/I386/TEST.DLL',name='TEST.DLL',target_sha256=sha(new),inputs=[dict(sha256=sha(old),recipe='patches/test.json.gz',recipe_sha256=sha(blob))])
        profile=dict(format='windows2000on386-profile-v1',display_name='Synthetic test only',sources=[dict(bytes=source.stat().st_size,sha256=digest(source))],components=[row],epoch=1797465600,cabinet_directory='I386',boot=dict(media=0,bytes=2048,sha256=sha(boot),load_segment=0,load_sectors=4))
        write_json(app/'profiles/w2k386.json',profile)
        return app,source,new
    def test_single_input_applies_embedded_patch_and_creates_unique_outputs(self):
        import pycdlib
        from w2k386.automatic import run_automatic
        with tempfile.TemporaryDirectory() as d:
            app,source,new=self.fixture(d);before=digest(source)
            with mock.patch('w2k386.automatic.downloads_directory',return_value=Path(d)):
                first=run_automatic(app,source,log=lambda s:None,reserve_gib=0)
                second=run_automatic(app,source,log=lambda s:None,reserve_gib=0)
            self.assertNotEqual(first['output_path'],second['output_path']);self.assertEqual(first['iso']['sha256'],second['iso']['sha256'])
            for result in [first,second]:
                out=Path(result['output_path']);self.assertTrue(out.is_relative_to(Path(d)/'Windows2000On386'));self.assertTrue(result['automatic_paths'])
                cd=pycdlib.PyCdlib();cd.open(str(out))
                try:
                    data=io.BytesIO();cd.get_file_from_iso_fp(data,iso_path='/I386/TEST.DLL;1');self.assertEqual(data.getvalue(),new)
                finally:cd.close()
            self.assertEqual(digest(source),before)
    def test_rejected_input_removes_only_its_empty_output_directory(self):
        from w2k386.automatic import run_automatic
        with tempfile.TemporaryDirectory() as d:
            app,source,_=self.fixture(d);unknown=Path(d)/'unknown.iso';unknown.write_bytes(b'not supported')
            with self.assertRaisesRegex(ValueError,'ISO no compatible'):run_automatic(app,unknown,d,log=lambda s:None,reserve_gib=0)
            root=Path(d)/'Windows2000On386';self.assertFalse(root.exists())
            root.mkdir();marker=root/'keep.txt';marker.write_text('existing result')
            with self.assertRaises(ValueError):run_automatic(app,unknown,d,log=lambda s:None,reserve_gib=0)
            self.assertEqual(list(root.iterdir()),[marker]);self.assertEqual(marker.read_text(),'existing result')
    def test_cancelled_automatic_build_keeps_checkpoint(self):
        from w2k386.automatic import run_automatic
        from w2k386.engine import Cancelled
        with tempfile.TemporaryDirectory() as d:
            app,source,_=self.fixture(d);cancel=threading.Event()
            def log(line):
                if line.startswith('Parche 386 incluido.'):cancel.set()
            with self.assertRaises(Cancelled):run_automatic(app,source,d,log=log,cancel=cancel,reserve_gib=0)
            states=list((Path(d)/'Windows2000On386').glob('*/_trabajo/BUILD-STATE.json'));self.assertEqual(len(states),1)
            self.assertEqual(json.loads(states[0].read_text())['status'],'cancelled')
    def test_GUI_needs_only_the_ISO_picker_and_uses_the_real_worker(self):
        import tkinter as tk
        from w2k386.gui import Application
        with tempfile.TemporaryDirectory() as d:
            app,source,_=self.fixture(d);root=tk.Tk();root.withdraw()
            try:
                gui=Application(root,app,dict(destination=d,reserve_gib=0));self.assertEqual(set(gui.values),{'source'})
                with mock.patch('w2k386.gui.filedialog.askopenfilename',return_value=str(source)) as picker, mock.patch('w2k386.gui.filedialog.askdirectory',side_effect=AssertionError('Unexpected folder prompt')), mock.patch('w2k386.gui.filedialog.asksaveasfilename',side_effect=AssertionError('Unexpected output prompt')):
                    gui.choose_and_build();limit=time.monotonic()+15
                    while gui.running and time.monotonic()<limit:root.update();time.sleep(.01)
                    picker.assert_called_once();self.assertFalse(gui.running);self.assertIsNotNone(gui.output_path);self.assertTrue(gui.output_path.is_file())
            finally:root.destroy()

class GUI(unittest.TestCase):
    def test_fields_progress_and_cancel(self):
        import tkinter as tk
        from w2k386.gui import Application
        root=tk.Tk();root.withdraw()
        try:
            gui=Application(root,APP,dict(source='a.iso',work='new-work',output='new.iso'))
            self.assertEqual(gui.arguments()['source'],'a.iso')
            gui.running=True;gui.events.put(('log','ISO 45%'));gui.pump()
            self.assertEqual(int(gui.progress['value']),45);gui.stop();self.assertTrue(gui.cancel.is_set())
            gui.events.put(('failed','Cancelled'));gui.pump();self.assertFalse(gui.running)
            self.assertEqual(str(gui.build_button['state']),'normal')
        finally:root.destroy()

if __name__=='__main__':unittest.main(verbosity=2)
