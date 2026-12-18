import hashlib,json,tempfile,unittest
from pathlib import Path
import lemma_search_perf_v63 as lemmas

class SerializationRegression(unittest.TestCase):
    def test_real_generator_writes_the_exact_declared_bytes(self):
        previous=lemmas.OUT
        try:
            with tempfile.TemporaryDirectory() as directory:
                lemmas.OUT=Path(directory);lemmas.build_lemmas()
                rows=json.loads((lemmas.OUT/'lemmas/result.json').read_text())['queries']
                self.assertEqual(len(rows),27)
                for row in rows:
                    raw=(lemmas.OUT/'lemmas'/(row['query_SHA256']+'.smt2')).read_bytes()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(),row['query_SHA256'])
                    self.assertNotIn(b'\r\n',raw)
        finally:lemmas.OUT=previous

if __name__=='__main__':unittest.main()
