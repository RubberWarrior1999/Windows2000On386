import unittest
from analyze_ring3_perf_v63 import parse,combine,SIZES,ORDERS

def fixture(benefit=2,control=0):
    lines=['V63 RING3 BEGIN','CLOCK hz 00000000001234de empty_min 0000000000000028 empty_max 0000000000000029 minimum_positive_call_pair 0000000000000028 cs 0000001b locked 00000001 unroll 00000010']
    for level,n in enumerate(SIZES):
        for rep in range(3):
            for order,variants in enumerate(ORDERS):
                for slot,v in enumerate(variants):
                    ticks=100000+n*16*10-(n*16*benefit if v==2 else 0)+(n*16*control if v==1 else 0)
                    lines.append('ROW '+' '.join(f'{k} {value:08x}' for k,value in dict(level=level,rep=rep,order=order,slot=slot,variant=v,n=n,seed=rep,value=42,qpc=ticks,cpu100=0,ms=0,flags=0x202).items()))
    return '\n'.join(lines+['DONE rows 000000d8 failures 00000000','V63 RING3 PASS'])

class Ring3Tests(unittest.TestCase):
    def test_single_boot_never_closes_reproducibility(self):
        r=combine([parse(fixture())]);self.assertIsNone(r['minimum_qualified_fragment_executions'])
    def test_two_boots_and_noise_floor_required(self):
        r=combine([parse(fixture()),parse(fixture())]);self.assertIsNotNone(r['minimum_qualified_fragment_executions']);self.assertFalse(r['production_promoted'])
    def test_zero_difference_never_admitted(self):
        r=combine([parse(fixture(benefit=0)),parse(fixture(benefit=0))]);self.assertIsNone(r['minimum_qualified_fragment_executions'])
    def test_pooled_gain_cannot_hide_one_boot_failing_its_own_controls(self):
        r=combine([parse(fixture(benefit=1,control=2)),parse(fixture(benefit=8,control=0))]);self.assertIsNone(r['minimum_qualified_fragment_executions'])
    def test_address_control_can_veto_apparent_gain(self):
        r=combine([parse(fixture(control=5)),parse(fixture(control=5))]);self.assertIsNone(r['minimum_qualified_fragment_executions'])
    def test_CPL0_is_not_Ring3(self):
        with self.assertRaises(AssertionError):parse(fixture().replace('cs 0000001b','cs 00000008'))
    def test_unlocked_code_is_not_qualified(self):
        with self.assertRaises(AssertionError):parse(fixture().replace('locked 00000001','locked 00000000'))
    def test_corrupted_result_or_repeated_row_is_rejected(self):
        with self.assertRaises(AssertionError):parse(fixture().replace('value 0000002a','value 0000002b',1))
    def test_missing_or_negative_clock_data_is_not_a_measurement(self):
        with self.assertRaises(AssertionError):parse(fixture().replace('V63 RING3 PASS',''))

if __name__=='__main__':unittest.main()
