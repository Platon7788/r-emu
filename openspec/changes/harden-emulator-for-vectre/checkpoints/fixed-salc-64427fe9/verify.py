"""Verify saved observations, not a new hardware execution."""
import csv, hashlib, json
from pathlib import Path
p = Path(__file__).resolve().parent
meta = json.loads((p / 'rows.json').read_text())
assert hashlib.sha256((p / 'rows.tsv').read_text().encode()).hexdigest() == meta['table_sha256_lf']
with (p / 'rows.tsv').open() as f:
    rows = list(csv.DictReader(f, delimiter='\t'))
assert len(rows) == meta['rows'] == 320
for index, row in enumerate(rows):
    s = {k: int(v) for k,v in row.items()}
    flags = s['flags']
    assert index == s['draw'] and flags & ~0xcd5 == 0
    assert flags == s['remu_flags'] == s['pe32_flags']
    assert (s['eax'] & ~255 | (255 if flags & 1 else 0)) == s['remu_eax'] == s['pe32_eax']
assert sum(int(row['flags']) & 1 for row in rows) == meta['cf1'] == 162
print('320 recorded PE32 / Remu64 / arithmetic projections agree')
