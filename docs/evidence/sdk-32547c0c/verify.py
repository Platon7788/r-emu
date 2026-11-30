"""Read-only replay. No engine, capture command or recorded executable is loaded."""
from pathlib import Path
import csv, hashlib, json, sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from acquire import oracle, from_csv, same

def check(folder):
    summary = json.loads((folder / 'three-way.json').read_bytes())
    native = json.loads((folder / 'native-witness.json').read_bytes())
    expected = oracle()
    if len(expected) != 112 or summary['states_per_implementation'] != 112:
        raise ValueError('wrong row count')
    def checked(name, digest):
        path = folder / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f'capture hash mismatch: {name}')
        return path
    rows = from_csv(checked('peer-rows.csv', summary['peer_csv_sha256']))
    same(expected, rows)
    for bits, abi, machine in ((32, 'i686-pc-windows-msvc', '0x14c'), (64, 'x86_64-pc-windows-msvc', '0x8664')):
        same(expected, from_csv(checked(f'ext-{abi}.csv', summary['remu_csv_sha256'][abi])))
        info = native[abi]
        if info['pe_machine'] != machine or info['prefix_rows'] != 48:
            raise ValueError('wrong witness profile')
        got = [tuple(map(int, row)) for row in csv.reader(checked(f'native-{abi}.csv', info['csv_sha256']).read_text().splitlines())]
        want = [(b,k,i,a,c,f) for b,k,kind,i,ip,a,c,rb,f in expected if b == bits and kind == 'step']
        same(want, got)
    return '112/112 known-state matches per engine/ABI; 48/48 native arithmetic prefixes per PE ABI'

if __name__ == '__main__':
    print(check(HERE / 'observed'))
