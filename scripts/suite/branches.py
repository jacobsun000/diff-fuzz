"""Post-run branch accounting for the existing fixed strtol implementation units."""

import gzip
import json
import shutil
import subprocess
from pathlib import Path

from .catalog import CASES


def report(out, records):
    root = Path(__file__).resolve().parents[2]
    tools = root / "scripts/suite"
    manifest = root / "build/coverage/instrumentation.json"
    if not manifest.exists():
        subprocess.run(["python3", root / "scripts/build-coverage.py"], check=True)
    units = json.loads(manifest.read_text())["units"]
    result = {}
    for role, library in (("after", "musl"), ("glibc", "glibc")):
        work = out / "branches" / library
        work.mkdir(parents=True)
        objects = []
        for unit in units:
            if unit["library"] != library:
                continue
            obj = work / Path(unit["object"]).name
            args = [
                a.replace(unit["object"], str(obj))
                for a in unit["command"]
                if a != "-fsanitize-coverage=trace-pc"
            ]
            args += [
                "-ftest-coverage",
                "-fprofile-arcs",
                "-fprofile-info-section=gcov_info",
            ]
            subprocess.run(args, cwd=unit["cwd"], check=True)
            objects.append(obj)
        if len(objects) != 2:
            raise ValueError("Missing strtol coverage units")
        # One vector per invocation. No dispatcher calls into strtol, and no
        # other function's conformance inputs contribute to this denominator.
        source = work / "profile.c"
        body = [
            '#include "' + str(tools / "headers.h") + '"',
            (tools / "profile.c").read_text(),
            "int main(int argc,char **argv) { if(argc!=2) return 2;",
            'loc=newlocale(LC_ALL_MASK,"C",0); if (!loc) return 3;',
            "if(atexit(save_profile)) return 4;",
        ]
        for idx, (_, code) in enumerate(CASES["strtol"][1]):
            body.append(f'if(!strcmp(argv[1],"{idx}")) {{ {code} return 0; }}')
        source.write_text("\n".join(body + ["return 2; }"]))
        binary = work / "worker"
        subprocess.run(
            [
                "bash",
                tools / "link.sh",
                source,
                binary,
                root / "build/install" / library,
                *objects,
                "-lgcov",
            ],
            check=True,
        )
        aggregate = None
        for row in records["strtol"]["rows"]:
            idx = row["index"]
            cwd = work / f"input-{idx}"
            cwd.mkdir()
            raw = subprocess.check_output(
                [binary, str(idx)],
                cwd=cwd,
                timeout=10,
                env={"LC_ALL": "C", "TZ": "UTC"},
            ).decode()
            if raw != row["outputs"][role]["raw"]:
                raise ValueError(
                    f"Instrumented output mismatch for {library} input {idx}"
                )
            if aggregate is None:
                aggregate = cwd
            else:
                merged = work / f"merged-{idx}"
                subprocess.run(
                    ["gcov-tool", "merge", aggregate, cwd, "-o", merged], check=True
                )
                aggregate = merged
        counts = {}
        for obj in objects:
            shutil.copy(aggregate / obj.with_suffix(".gcda").name, work)
            subprocess.run(
                ["gcov", "-b", "-c", "-j", obj],
                cwd=work,
                check=True,
                stdout=subprocess.PIPE,
            )
            with gzip.open(work / (obj.stem + ".gcov.json.gz")) as f:
                data = json.load(f)
            edges = [
                branch["count"]
                for file in data["files"]
                for line in file["lines"]
                for branch in line["branches"]
            ]
            counts[obj.name] = {
                "taken": sum(count > 0 for count in edges),
                "total": len(edges),
            }
        result[library] = {
            "units": counts,
            **{key: sum(c[key] for c in counts.values()) for key in ("taken", "total")},
        }
    return result
