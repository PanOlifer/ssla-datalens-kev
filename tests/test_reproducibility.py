"""Проверка воспроизводимости фиксированного среза CISA KEV."""
from pathlib import Path
import tempfile
import subprocess
import sys
import json
import hashlib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOLUTION = ROOT / "Решение"

class KEVTest(unittest.TestCase):
    def test_snapshot(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "KEV_DataLens.csv"
            report = Path(temp_dir) / "Контрольные_значения.json"
            subprocess.run([sys.executable, str(SOLUTION / "prepare_kev.py"),
                            "--out", str(out), "--report", str(report)], check=True)
            self.assertEqual(out.read_bytes(), (SOLUTION / out.name).read_bytes())
            self.assertEqual(report.read_bytes(), (SOLUTION / report.name).read_bytes())
            data = json.loads(report.read_text())
            self.assertEqual(data["count"], 1861)
            self.assertEqual(data["unique_cve"], 1861)
            self.assertEqual(data["ransomware"], {"Known": 366, "Unknown": 1495})
            self.assertEqual(data["year_2026"]["count"], 377)
            self.assertEqual(data["thresholds"]["14"], 572)
            self.assertEqual(data["thresholds"]["21"], 1597)
            self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), data["prepared_sha256"])

if __name__ == "__main__":
    unittest.main()
