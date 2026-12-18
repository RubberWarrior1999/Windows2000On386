import struct
import unittest
import gdi_differential_v48 as d


def native():
    w = [0] * 32
    vals = {0:0x4e323456,1:42,3:4096,4:4096,5:0xfffffff0,6:16,7:32,
            8:4,9:4,10:0x12345678,11:0xdeadbeef,12:1,13:1,14:1,
            15:0x1b,16:0x23,19:4,21:0x21444e45}
    for k,v in vals.items(): w[k]=v
    return struct.pack('<32I',*w)


def change(data, index, value):
    result=bytearray(data)
    struct.pack_into('<I',result,index*4,value)
    return bytes(result)


def emf(window):
    w=[0]*32
    for k,v in {0:0x45373456,1:47,3:14,4:16,5:16,6:180,7:100,
                8:200,10:0x77f10000,11:196608,12:196608,13:1,15:0x21444e45}.items(): w[k]=v
    result=bytearray(struct.pack('<32I',*w))
    result[64:80]=window
    result[80:96]=window
    return bytes(result)


class DifferentialTests(unittest.TestCase):
    def test_full_byte_equality(self):
        data=bytes(range(256))*768
        result=d.bitmap_compare(data,data)
        self.assertTrue(result['equal'])
        self.assertEqual(result['bytes_compared'],196608)
        self.assertEqual(result['different_bytes'],0)
        self.assertEqual(result['reference_sha256'],result['experimental_sha256'])

    def test_one_byte_position(self):
        a=bytes(196608);b=bytearray(a);b[768+3*7+2]=255
        result=d.bitmap_compare(a,b)
        self.assertEqual(result['different_bytes'],1)
        self.assertEqual(result['different_pixels'],1)
        self.assertEqual(result['first_difference']['channel'],'R')
        self.assertEqual(result['bounding_box'],[7,1,7,1])

    def test_padding_and_bottom_up(self):
        result=d.bitmap_compare(bytes(8),b'\x01\0\0\x02\0\0\0\0',width=1,height=2,stride=4,top_down=False)
        self.assertEqual(result['different_padding_bytes'],1)
        self.assertEqual(result['bounding_box'],[0,1,0,1])

    def test_bad_size_rejected(self):
        with self.assertRaises(ValueError):d.bitmap_compare(b'',b'')
        with self.assertRaises(ValueError):d.normalize_native(b'')

    def test_native_wrap_and_incidental_times(self):
        a=d.normalize_native(native())
        b=d.normalize_native(change(change(change(native(),5,100),6,133),7,33))
        self.assertTrue(a['valid']);self.assertTrue(b['valid'])
        self.assertTrue(d.compare_records(a,b)['functional_equal'])
        self.assertNotEqual(a['incidental'],b['incidental'])

    def test_native_timing_consistency(self):
        self.assertFalse(d.normalize_native(change(native(),7,3))['valid'])

    def test_dr6_reserved_and_errors_never_hidden(self):
        a=d.normalize_native(native())
        for index in (2,17,22,31):
            b=d.normalize_native(change(native(),index,123))
            self.assertFalse(d.compare_records(a,b)['functional_equal'])

    def test_emf_incidental_only(self):
        window=bytes(range(16));a=d.normalize_emf(emf(window),window)
        raw=emf(window)
        for i in (6,7,8,10):raw=change(raw,i,1234+i)
        b=d.normalize_emf(raw,window)
        self.assertTrue(a['valid'] and b['valid'])
        self.assertTrue(d.compare_records(a,b)['functional_equal'])

    def test_emf_implementation_separate_and_bound(self):
        a=bytes(range(16));b=bytes(range(16,32))
        left=d.normalize_emf(emf(a),a);right=d.normalize_emf(emf(b),b)
        self.assertTrue(d.compare_records(left,right)['functional_equal'])
        self.assertTrue(left['valid'] and right['valid'])
        self.assertFalse(d.normalize_emf(emf(a),b)['valid'])

    def test_emf_last_error_reserved_preserved(self):
        window=bytes(16);a=d.normalize_emf(emf(window),window)
        for index in (9,24,31):
            b=d.normalize_emf(change(emf(window),index,99),window)
            self.assertFalse(d.compare_records(a,b)['functional_equal'])

    def test_stage_attribution_requires_same_input(self):
        a=[dict(operation='TextOutW#1',input_sha256='same',bitmap=b'a',functional={})]
        b=[dict(operation='TextOutW#1',input_sha256='same',bitmap=b'b',functional={})]
        self.assertEqual(d.first_divergent_operation(a,b)['operation'],'TextOutW#1')
        b[0]['input_sha256']='different'
        self.assertEqual(d.first_divergent_operation(a,b)['status'],'incomparable_operation_or_inputs')

    def api_trace(self, handle=123):
        entries=[(api,handle if api in (1,2,3,4,5,7,10) else 1) for api in d.EXPECTED_API_IDS]
        raw=b''.join(struct.pack('<II',*entry) for entry in entries)
        return struct.pack('<4I',0x41383456,48,len(raw)+16,0)+raw

    def test_api_handles_preserved_but_normalized(self):
        a=d.normalize_api(self.api_trace(123),123)
        b=d.normalize_api(self.api_trace(456),456)
        self.assertTrue(a['valid'] and b['valid'])
        self.assertTrue(d.compare_records(a,b)['functional_equal'])
        self.assertNotEqual(a['raw_returns'],b['raw_returns'])

    def test_api_bool_exact_value_not_hidden(self):
        original=self.api_trace();changed=bytearray(original)
        struct.pack_into('<I',changed,16+5*8+4,2)
        a=d.normalize_api(original,123);b=d.normalize_api(changed,123)
        self.assertTrue(a['valid'] and b['valid'])
        self.assertFalse(d.compare_records(a,b)['functional_equal'])

    def test_api_sequence_and_handle_relation_checked(self):
        raw=bytearray(self.api_trace())
        idx=[i for i,v in enumerate(d.EXPECTED_API_IDS) if v==4][-1]
        struct.pack_into('<I',raw,16+idx*8+4,999)
        self.assertFalse(d.normalize_api(raw,123)['valid'])
        raw=bytearray(self.api_trace());struct.pack_into('<I',raw,16,2)
        self.assertFalse(d.normalize_api(raw,123)['valid'])


if __name__=='__main__':unittest.main(verbosity=2)
