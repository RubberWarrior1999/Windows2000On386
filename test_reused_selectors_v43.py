"""Run the full v42 final-PE suite against the reservation-reusing v43 PEs."""
import test_equivalent_encodings_v42 as tests
import direct_386_backend as d
if __name__=='__main__':
    tests.O=d.R/'installer-v43';tests.REPORT=d.R/'reports/reuse-v43';tests.main()
