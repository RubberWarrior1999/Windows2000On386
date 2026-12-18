"""v66 shared SSD reserve 25GB; small scoped accounting and creation preflight."""
from dxt_v66_common import *
import ctypes
from ctypes import wintypes as W

RESERVE=25_000_000_000
STOP_LARGE=35_000_000_000
LIMIT=5_000_000_000


def free():
 k=ctypes.WinDLL('kernel32',use_last_error=True);k.GetDiskFreeSpaceExW.argtypes=[W.LPCWSTR,*([ctypes.POINTER(ctypes.c_ulonglong)]*3)];k.GetDiskFreeSpaceExW.restype=W.BOOL
 available,total,raw=(ctypes.c_ulonglong()for _ in range(3));assert k.GetDiskFreeSpaceExW(str(R),ctypes.byref(available),ctypes.byref(total),ctypes.byref(raw))
 return dict(available_bytes=available.value,total_bytes=total.value,free_bytes=raw.value)


def monitor():
 init();space=free();rows=[]
 for p in OUT.rglob('*'):
  if p.is_file():rows.append(dict(path=str(p.relative_to(OUT)),logical_bytes=p.stat().st_size))
 # SQLite temp/WAL files must be in OUT or an explicitly registered directory.
 logical=sum(r['logical_bytes']for r in rows);p=OUT/'storage.json';old=read(p)if p.exists()else{}
 row=dict(utc=utc(),initial_free_bytes=old.get('initial_free_bytes',space['available_bytes']),space=space,
  session_logical_bytes=logical,maximum_observed_logical_bytes=max(old.get('maximum_observed_logical_bytes',0),logical),
  minimum_observed_free_bytes=min(old.get('minimum_observed_free_bytes',space['available_bytes']),space['available_bytes']),
  shared_reserve_bytes=RESERVE,growth_limit_bytes=LIMIT,stop_large_below_bytes=STOP_LARGE,
  mode='LOW_STORAGE_ANALYSIS_ONLY'if space['available_bytes']<=RESERVE else'NO_LARGE_IMAGES_OR_TRACES'if space['available_bytes']<STOP_LARGE else'NORMAL',
  largest=sorted(rows,key=lambda r:-r['logical_bytes'])[:20],
  scopes=[str(OUT)],large_originals_not_copied=True,
  same_desktop_session_XP486_growth_already_charged_bytes=3_401_461_760,
  conservative_remaining_combined_session_bytes=max(0,LIMIT-3_401_461_760-logical),
  pending='Register any private-file delta and external temporary/WAL roots before mutation; current monitor only covers this v66 evidence tree')
 save('storage.json',row)
 with(OUT/'storage-samples.jsonl').open('a',encoding='utf-8')as f:f.write(json.dumps(row)+'\n')
 return row


def admit(estimated_extra,large=False):
 assert isinstance(estimated_extra,int)and estimated_extra>=0
 row=monitor();available=row['space']['available_bytes'];reasons=[]
 if large and available<STOP_LARGE:reasons.append('Free space below 35GB: no new large image/capture')
 if estimated_extra and available-estimated_extra<RESERVE:reasons.append('Would breach shared 25GB reserve')
 if estimated_extra>row['conservative_remaining_combined_session_bytes']:reasons.append('Would exceed conservative combined session 5GB growth target')
 return dict(allowed=not reasons,reasons=reasons,estimate_bytes=estimated_extra,storage=row)


if __name__=='__main__':
 row=monitor();print(json.dumps({k:row[k]for k in ['utc','space','shared_reserve_bytes','session_logical_bytes','conservative_remaining_combined_session_bytes','mode']}))
