"""Choose fresh local output paths; use only the patch resources in the app."""
from pathlib import Path
import ctypes as C,datetime,sys,uuid
from .engine import Builder
from .util import write_json

def downloads_directory():
    if sys.platform=='win32':
        class GUID(C.Structure):
            _fields_=[('data',C.c_ubyte*16)]
        folder=GUID((C.c_ubyte*16).from_buffer_copy(uuid.UUID('374de290-123f-4565-9164-39c4925e467b').bytes_le))
        path=C.c_void_p();shell=C.WinDLL('shell32');ole=C.WinDLL('ole32')
        shell.SHGetKnownFolderPath.argtypes=[C.POINTER(GUID),C.c_uint32,C.c_void_p,C.POINTER(C.c_void_p)]
        shell.SHGetKnownFolderPath.restype=C.c_long;ole.CoTaskMemFree.argtypes=[C.c_void_p]
        code=shell.SHGetKnownFolderPath(C.byref(folder),0,None,C.byref(path))
        if code==0:
            try:return Path(C.wstring_at(path.value))
            finally:ole.CoTaskMemFree(path)
    return Path.home()/'Downloads'

def run_automatic(app,source,destination=None,log=print,cancel=None,reserve_gib=10,max_new_gib=4,on_paths=None):
    parent=Path(destination) if destination else downloads_directory()
    parent=parent.resolve(strict=True)
    if not parent.is_dir():raise ValueError('La carpeta de destino no existe.')
    root=parent/'Windows2000On386';root_was_new=not root.exists();root.mkdir(exist_ok=True)
    stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    job=root/('ISO-'+stamp+'-'+uuid.uuid4().hex[:8]);job.mkdir()
    work=job/'_trabajo';output=job/'Windows2000On386.iso'
    try:
        builder=Builder(app,source,work,output,log=log,cancel=cancel,reserve_gib=reserve_gib,max_new_gib=max_new_gib)
    except BaseException:
        # Only remove the empty directories this invocation just created.
        # Any partial result or concurrent output makes rmdir fail and is kept.
        try:job.rmdir()
        except OSError:pass
        if root_was_new:
            try:root.rmdir()
            except OSError:pass
        raise
    paths=dict(directory=str(job),work=str(work),output=str(output))
    if on_paths:on_paths(paths)
    log('Parche 386 incluido. ISO de salida: '+str(output))
    try:result=builder.run()
    except BaseException:
        log('Se conservan el estado y los archivos de esta ejecución en '+str(job));raise
    result.update(output_path=str(output),result_directory=str(job),automatic_paths=True)
    write_json(output.with_suffix('.iso.build.json'),result)
    write_json(work/'BUILD-STATE.json',result)
    return result
