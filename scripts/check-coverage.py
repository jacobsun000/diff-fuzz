#!/usr/bin/env python3
"""Check real instrumented workers against baseline and attribute PCs to libc."""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
cases = [b'', b'0', b'-17tail', b'0x2a', b'077', b' \t+42z',
         b'9223372036854775808', b'-9223372036854775809', b'\xff42']
with tempfile.TemporaryDirectory(prefix='coverage-check-', dir=ROOT / 'build') as directory:
    for lib, sources in [('musl', {'strtol.c', 'intscan.c'}),
                         ('glibc', {'strtol.c', 'strtol_l.c'})]:
        seen = set()
        variants = set()
        binary = ROOT / 'build/coverage/workers' / lib
        for base in [0, 2, 8, 10, 16, 36]:
            for payload in cases:
                data = str(base).encode() + b'\n' + payload
                trace = Path(directory) / f'{lib}.coverage'
                env = dict(os.environ, LC_ALL='C', TZ='UTC')
                env.pop('DIFF_COVERAGE_FILE', None)
                baseline = subprocess.check_output([ROOT / 'build/workers' / lib, '--strtol'], input=data, env=env, timeout=5)
                env['DIFF_COVERAGE_FILE'] = str(trace)
                output = subprocess.check_output([binary, '--strtol'], input=data, env=env, timeout=5)
                assert baseline == output, (lib, data, baseline, output)
                content = trace.read_text().splitlines()
                assert content[0] == 'trace-pc-v1' and len(content) > 1
                variants.add(tuple(sorted(content[1:])))
                for line in content[1:]:
                    seen.update(int(pc, 16) for pc in line.split('\t') if int(pc, 16))
        files = set()
        for pc in sorted(seen):
            source = subprocess.check_output(['addr2line', '-e', binary, hex(pc-1)], text=True).strip()
            filename = source.split(':')[0]
            assert Path(filename).resolve().is_relative_to(ROOT / 'references' / lib), (lib, pc, source)
            assert Path(filename).name in sources | {'ctype.h', 'shgetc.h'}, (lib, pc, source)
            files.add(Path(filename).name)
        assert sources <= files, (lib, files)
        assert len(variants) > 1, 'Coverage does not respond to input'
        print(f'{lib}: 54 baseline-equivalent inputs, {len(seen)} PCs in {sorted(files)}, {len(variants)} distinct traces')
