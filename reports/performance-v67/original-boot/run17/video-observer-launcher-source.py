"""Read-only video observation of the existing v67 working VM."""
import sys,json
from v67_common import OUT,WORK
import run_original_boot_v66 as original
original.SLOT=WORK
import run_msvcrt_v67 as campaign
build=json.loads((OUT/'original-boot'/f'run{int(sys.argv[2]):02d}'/'build.json').read_text())
campaign.GUEST_MEMORY_BYTES=build.get('memory_bytes',32<<20)
if sys.argv[1]=='inspect':
    import inspect_historical_video_v66 as target
    target.HistoricalReader=campaign.CampaignReader
    target.OUT=OUT;target.main(int(sys.argv[2]))
else:
    import watch_historical_boot_v66 as target
    target.HistoricalReader=campaign.CampaignReader
    target.OUT=OUT;target.main(int(sys.argv[2]),10800)
