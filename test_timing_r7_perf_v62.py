import unittest
import json
from pathlib import Path
from analyze_timing_r7_perf_v62 import analyze


class TimingReceiptTests(unittest.TestCase):
    def sample(self):
        lines = ['V62 R7 KERNEL32 AABA BEGIN', 'CLOCK qpc_hz 00123456 empty_pair_min 00000001 empty_pair_max 00000002']
        for phase in range(4):
            lines.append(f'COUNT phase {phase:08x} cases 00000002 bp 00000004 db 00000004 pending 00000000 failures 00000000')
            before = [1, 2, 3, 4, 5, 6, 3, 8, 0x7c5a6372, 0x202]
            after = before.copy(); after[6] = 0xfffffffd if phase == 2 else 3
            after[8] = 0x7c5a6373 if phase == 2 else 0x7c5a6374
            lines.append('FIRST_BP_GPR_EIP_EFLAGS '+' '.join(f'{n:08x}' for n in before))
            lines.append('FIRST_DB_GPR_EIP_EFLAGS '+' '.join(f'{n:08x}' for n in after))
            lines.append(f'TIMING phase {phase:08x} variant '+('B' if phase == 2 else 'A')+
                         ' cases 00000008 qpc 0000000000000100 ticks_ms 00000001 breakpoints_during_timing 00000000 failures 00000000')
        lines += ['RESTORED original_bytes 00000001 failures 00000000', 'V62 R7 AABA PASS']
        return '\n'.join(lines)

    def check(self, log):
        return analyze(log, 'CHILD ORIGINAL BYTES PASS',
                       'PID 00000042 WAIT 00000000 EXIT 00000000\nV62 LAUNCHER COMPLETE')

    def test_complete_control_does_not_become_a_speedup_certificate(self):
        result = self.check(self.sample())
        self.assertEqual(result['B_over_A_median'], 1)
        self.assertFalse(result['production_promoted'])
        self.assertFalse(result['Windows_system_speedup_measured'])

    def test_actual_guest_receipt_header_and_contexts(self):
        fixture = Path(__file__).resolve().parent/'research/regressions/v62-r7-live-receipt.json'
        logs = json.loads(fixture.read_text())['logs']
        result = analyze(logs['/B62KT.TXT'], logs['/B62KC.TXT'], logs['/B62WR.TXT'])
        self.assertEqual(result['observed_site_VA'], '0x7c5a6371')
        self.assertEqual(result['counted_cases'], 8)
        self.assertGreater(result['B_over_last_A'], 1)
        self.assertFalse(result['Windows_system_speedup_measured'])

    def test_incomplete_log_is_not_pass(self):
        with self.assertRaises(AssertionError):
            self.check(self.sample().replace('V62 R7 AABA PASS', ''))

    def test_breakpoints_cannot_be_included_in_timing(self):
        with self.assertRaises(AssertionError):
            self.check(self.sample().replace('breakpoints_during_timing 00000000',
                                            'breakpoints_during_timing 00000001', 1))

    def test_partial_debug_rearm_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.check(self.sample().replace('db 00000004', 'db 00000003', 1))

    def test_EAX_context_corruption_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.check(self.sample().replace('FIRST_DB_GPR_EIP_EFLAGS 00000001',
                                            'FIRST_DB_GPR_EIP_EFLAGS 00000002', 1))

    def test_single_fast_B_sample_is_not_promoted(self):
        log = self.sample().replace('variant B cases 00000008 qpc 0000000000000100',
                                    'variant B cases 00000008 qpc 0000000000000001')
        result = self.check(log)
        self.assertTrue(result['B_below_all_A_batches'])
        self.assertFalse(result['Windows_system_speedup_measured'])


if __name__ == '__main__':
    unittest.main()
