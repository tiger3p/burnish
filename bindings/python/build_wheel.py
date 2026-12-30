#!/usr/bin/env python3
"""Build a self-contained platform wheel for `burnish-client` bundling `libburnish_client`.

Usage:
  python3 bindings/python/build_wheel.py [--lib zig-out/lib/libburnish_client.dylib] [--out-dir dist/wheels] [--repair]
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def default_lib_path(repo_root: Path) -> Path:
    if sys.platform == "darwin":
        ext = ".dylib"
    elif sys.platform == "win32":
        ext = ".dll"
    else:
        ext = ".so"
    return repo_root / "zig-out" / "lib" / f"libburnish_client{ext}"


def linux_auditwheel_plat() -> str:
    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        arch = "aarch64"
    elif machine in ("x86_64", "amd64"):
        arch = "x86_64"
    else:
        raise RuntimeError(f"Unsupported Linux architecture for auditwheel: {machine}")
    glibc_ver = platform.libc_ver()[1] or "2.35"
    parts = glibc_ver.split(".")
    major = int(parts[0]) if parts and parts[0].isdigit() else 2
    minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 35
    return f"manylinux_{major}_{minor}_{arch}"


def main() -> int:
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parents[1]

    parser = argparse.ArgumentParser(description="Build platform wheel for burnish-client")
    parser.add_argument("--lib", type=Path, default=None, help="Path to prebuilt libburnish_client shared library")
    parser.add_argument("--out-dir", type=Path, default=repo_root / "dist" / "wheels", help="Output wheel directory")
    parser.add_argument(
        "--repair",
        action="store_true",
        help="Run delocate-wheel (macOS) or auditwheel repair (Linux) to vendor OpenSSL shared libraries",
    )
    parser.add_argument("--sdist", action="store_true", help="Also build source distribution (.tar.gz)")
    args = parser.parse_args()

    lib_src = (args.lib or default_lib_path(repo_root)).resolve()
    if not lib_src.is_file():
        raise FileNotFoundError(f"Native shared library not found: {lib_src} (run 'zig build -Doptimize=ReleaseFast' first)")

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    staged_dir = pkg_dir / "burnish_client" / "_lib"
    if staged_dir.exists():
        shutil.rmtree(staged_dir)
    staged_dir.mkdir(parents=True, exist_ok=True)

    try:
        shutil.copy2(lib_src, staged_dir / lib_src.name)
        build_env = os.environ.copy()
        if sys.platform == "darwin":
            build_env.setdefault("MACOSX_DEPLOYMENT_TARGET", "14.0")
        with tempfile.TemporaryDirectory(prefix="burnish-wheel-") as raw_tmp:
            tmp_dir = Path(raw_tmp)
            subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(tmp_dir), str(pkg_dir)],
                env=build_env,
                check=True,
            )
            wheels = list(tmp_dir.glob("burnish_client-*.whl"))
            if len(wheels) != 1:
                raise RuntimeError(f"Expected 1 built wheel, found: {wheels}")
            built_whl = wheels[0]

            if args.repair:
                repaired_dir = tmp_dir / "repaired"
                repaired_dir.mkdir()
                if sys.platform == "darwin":
                    subprocess.run(
                        ["delocate-wheel", "-w", str(repaired_dir), "-v", str(built_whl)],
                        check=True,
                    )
                elif sys.platform.startswith("linux"):
                    subprocess.run(
                        [
                            "auditwheel",
                            "repair",
                            "--plat",
                            linux_auditwheel_plat(),
                            "-w",
                            str(repaired_dir),
                            str(built_whl),
                        ],
                        check=True,
                    )
                else:
                    shutil.copy2(built_whl, repaired_dir / built_whl.name)
                rep_wheels = list(repaired_dir.glob("burnish_client-*.whl"))
                if len(rep_wheels) != 1:
                    raise RuntimeError(f"Expected 1 repaired wheel, found: {rep_wheels}")
                built_whl = rep_wheels[0]

            dest = out_dir / built_whl.name
            if dest.exists():
                dest.unlink()
            shutil.copy2(built_whl, dest)
            print(f"Built wheel: {dest}")

        if args.sdist:
            shutil.rmtree(staged_dir)
            subprocess.run(
                [sys.executable, "setup.py", "sdist", "--dist-dir", str(out_dir)],
                cwd=str(pkg_dir),
                check=True,
            )
    finally:
        if staged_dir.exists():
            shutil.rmtree(staged_dir)
        for build_artifact in (pkg_dir / "build", pkg_dir / "burnish_client.egg-info"):
            if build_artifact.exists():
                shutil.rmtree(build_artifact)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
