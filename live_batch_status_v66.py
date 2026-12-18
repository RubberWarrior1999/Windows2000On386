"""Small live root-log reads; observations remain unqualified until closed."""
from v66_common import *
from fat_paths_v66 import FATPaths

def main():
    fs=FATPaths(PRIVATE);rows={}
    try:
        for path in ['/BX66.PHS','/BX66CTL.TXT','/RTL66.TXT','/DXT66R4.TXT','/DXT61.TXT']:
            if fs.exists(path):
                raw=fs.content(path,max_bytes=1<<20);rows[path]=dict(bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest(),tail=raw[-1800:].decode('ascii',errors='backslashreplace'))
        save('Windows/native-batch/live-status.json',dict(epoch=time.time(),files=rows,reads=fs.read_calls,read_bytes=fs.read_bytes,qualification='LIVE_OBSERVATION_ONLY_NOT_CERTIFICATE'))
        print(rows,flush=True)
    finally:fs.close()

if __name__=='__main__':main()
