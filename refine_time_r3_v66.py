"""Bounded debug traces, repeated-window accounting and Windows A/A controls."""
from v66_common import *

def main():
    path=R/'native_time_probe_r3_v66.c';old=path.read_text();text=old;folder=O/'Windows/native-Time-r3';(folder/'source-before-controls.c').write_text(old)
    edits=[('step_rvas[512],step_dr6[512],step_dr7[512],step_flags[512]','step_rvas[4096],step_dr6[4096],step_dr7[4096],step_flags[4096]'),('if(step_count<512)','if(step_count<4096)'),('DWORD variant,i,n;FRAME frame;','DWORD variant,i,n,old_visits=0;FRAME frame;'),('if(n>=(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT)||step_rvas[i]!=(variant?new_starts[n]:old_starts[n]))failures++;','if(step_rvas[i]!=(variant?new_starts[n%NEW_STARTS_COUNT]:old_starts[n%OLD_STARTS_COUNT]))failures++;'),('if(n!=(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT))failure("STEP_BOUNDARIES_FAILED");','if(!n||n%(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT))failure("STEP_BOUNDARIES_FAILED");if(!variant)old_visits=n/OLD_STARTS_COUNT;else if(n/NEW_STARTS_COUNT!=old_visits)failure("STEP_VISITS_DIFFER");text("STEP_WINDOW_VISITS ");hex(variant);text(" count ");hex(n/(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT));text("\\r\\n");'),('DWORD order[8]={0,1,1,0,1,0,0,1}','DWORD order[10]={0,0,0,1,1,0,1,0,0,1}'),('for(k=0;k<8;k++)','for(k=0;k<10;k++)'),('text("PERF variant ")','text(k<2?"PERF_CONTROL variant ":"PERF variant ")')]
    for a,b in edits:assert text.count(a)==1,a;text=text.replace(a,b)
    path.write_text(text)
    import build_native_time_v66 as B
    B.FOLDER=folder;B.SOURCE_C=path;B.build();B.abi();save('Windows/native-Time-r3/controls-plan.json',dict(source_SHA256=sha(path),bounded_trace_events=4096,timing_controls='Two original/original1M API calls, then balanced8original/new batches',window_visits='Check repeated complete9/8instruction patterns and equal visit count; do not presume whole-API single invocation',full_OS_admission=False));print('R3 A/A controls and bounded TF visit accounting built',flush=True)

if __name__=='__main__':main()
