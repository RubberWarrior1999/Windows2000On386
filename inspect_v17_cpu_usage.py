"""Compare read-only v17 RAM captures using exact-kernel process time offsets."""
from pathlib import Path
import json, struct, sys, datetime
ROOT = Path(__file__).resolve().parent

def sample(label):
    folder = ROOT/'reports'/label
    ram = (folder/'guest-ram.bin').read_bytes()
    capture = json.loads((folder/'capture.json').read_text())
    runtime = json.loads((folder/'runtime-v17.json').read_text())
    assert runtime['v17_resident_shim_verified']
    def u(a): return struct.unpack_from('<I', ram, a)[0]
    def read(v, n):
        result = b''
        while n:
            d = u(0x30000 + 4*(v >> 22))
            assert d & 1 and not d & 128
            t = u((d & ~4095) + 4*((v >> 12) & 1023))
            assert t & 1 or (t & 0xc01) == 0x800
            k = min(n, 4096-(v & 4095))
            a = (t & ~4095) + (v & 4095)
            assert a+k <= len(ram)
            result += ram[a:a+k]
            v += k; n -= k
        return result
    increment = u(0x46cb90)
    low, hi1, hi2 = struct.unpack_from('<III', ram, 0x46cb84)
    assert hi1 == hi2
    processes = []
    for p in runtime['processes']:
        ep = int(p['eprocess'], 16)
        kernel, user = struct.unpack('<II', read(ep+0x38, 8))
        created = int.from_bytes(read(ep+0x88, 8), 'little')
        processes.append({**p, 'created':created, 'kernel_ticks':kernel,
                          'user_ticks':user, 'total_ticks':kernel+user,
                          'total_seconds':(kernel+user)*increment/1e7})
    return {'label':label, 'utc':capture['utc'], 'pid_host':capture['pid'],
            'increment_100ns':increment, 'tick_count':low+(hi1<<32),
            'processes':processes}

a, b = map(sample, sys.argv[1:3])
assert a['pid_host'] == b['pid_host'] == 24344
assert a['increment_100ns'] == b['increment_100ns']
elapsed_ticks = b['tick_count'] - a['tick_count']
assert elapsed_ticks > 0
old = {(p['pid'],p['eprocess'],p['created']):p for p in a['processes']}
for p in b['processes']:
    prev = old.get((p['pid'],p['eprocess'],p['created']))
    if prev:
        delta = sum((p[k]-prev[k]) & 0xffffffff for k in ('kernel_ticks','user_ticks'))
        p['interval_ticks'] = delta
        p['interval_seconds'] = delta*b['increment_100ns']/1e7
        p['interval_cpu_percent'] = 100*delta/elapsed_ticks
result = {
    'read_only':True, 'live_nonatomic':True, 'host_pid':24344,
    'start':a['utc'], 'end':b['utc'],
    'elapsed_wall_seconds':(datetime.datetime.fromisoformat(b['utc'])-datetime.datetime.fromisoformat(a['utc'])).total_seconds(),
    'elapsed_guest_seconds':elapsed_ticks*b['increment_100ns']/1e7,
    'increment_100ns':b['increment_100ns'],
    'offset_evidence':{'exact_kernel':'installer-v17/ntoskrnl.exe',
        'kernel_time': 'EPROCESS+0x38', 'user_time':'EPROCESS+0x3c',
        'confirmed_by':'NtQueryInformationProcess, RVA 0xdf0ce; preserved time-offset-code.json in first capture',
        'time_increment_physical':'0x46cb90', 'tick_count_physical':'0x46cb84'},
    'current_ranking':sorted(b['processes'],key=lambda p:p.get('interval_ticks',-1),reverse=True),
    'accumulated_ranking':sorted(b['processes'],key=lambda p:p['total_ticks'],reverse=True),
    'accounted_interval_percent':sum(p.get('interval_cpu_percent',0) for p in b['processes']),
    'limitations':'UP guest counters; excludes idle, exited processes and separately charged interrupts/DPC. Not normalized. Captures are live and non-atomic.'
}
out = ROOT/'reports'/sys.argv[2]/'cpu-comparison.json'
out.write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps(result,indent=2))
