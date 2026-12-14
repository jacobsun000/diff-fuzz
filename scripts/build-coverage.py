#!/usr/bin/env python3
"""Recompile original strtol implementation units with GCC coverage callbacks."""
import json
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'build/coverage'
OUT.mkdir(parents=True, exist_ok=True)
manifest = {'instrumentation': 'gcc-trace-pc-v1', 'units': []}
for lib, targets, command, cwd in [
    ('musl', {'strtol.lo', 'intscan.lo'},
     ['make', '-C', str(ROOT / 'build/musl'), '-Bn',
      'obj/src/stdlib/strtol.lo', 'obj/src/internal/intscan.lo'], ROOT / 'build/musl'),
    ('glibc', {'strtol.o', 'strtol_l.o'},
     ['make', '-C', str(ROOT / 'build/glibc'), '-n', '-W',
      str(ROOT / 'references/glibc/stdlib/strtol_l.c'), 'stdlib/subdir_lib'],
     ROOT / 'references/glibc/stdlib'),
]:
    directory = OUT / lib
    directory.mkdir(exist_ok=True)
    plan = subprocess.check_output(command, text=True)
    (directory / 'make-plan.txt').write_text(plan)
    found = set()
    for line in plan.splitlines():
        if not line.startswith('gcc '):
            continue
        args = shlex.split(line)
        if '-o' not in args:
            continue
        old = args[args.index('-o') + 1]
        name = Path(old).name
        if name not in targets or name in found:
            continue
        found.add(name)
        obj = directory / (Path(name).stem + '.o')
        for flag, value in [('-o', str(obj)), ('-MF', str(obj) + '.d'), ('-MT', str(obj))]:
            if flag in args:
                args[args.index(flag) + 1] = value
        args += ['-g', '-fsanitize-coverage=trace-pc']
        subprocess.run(args, cwd=cwd, check=True)
        symbols = subprocess.check_output(['nm', '-u', str(obj)], text=True)
        if '__sanitizer_cov_trace_pc' not in symbols:
            raise RuntimeError(f'Missing instrumentation in {obj}')
        manifest['units'].append({'library': lib, 'object': str(obj),
                                  'cwd': str(cwd), 'command': args})
    if found != targets:
        raise RuntimeError(f'{lib}: missing compiler commands for {targets - found}')
manifest['gcc'] = subprocess.check_output(['gcc', '--version'], text=True)
(OUT / 'instrumentation.json').write_text(json.dumps(manifest, indent=2) + '\n')
