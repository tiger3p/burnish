"""Platform-tagged wheel packaging for burnish-client when _lib/ bundles libburnish_client."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from setuptools import Distribution, setup

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover
    try:
        from wheel.bdist_wheel import bdist_wheel as _bdist_wheel
    except ImportError:  # pragma: no cover
        _bdist_wheel = None  # type: ignore[assignment]


def _has_bundled_native_lib() -> bool:
    lib_dir = Path(__file__).resolve().parent / "burnish_client" / "_lib"
    if not lib_dir.is_dir():
        return False
    return any(
        p.is_file() and (p.name.endswith(".dylib") or ".so" in p.name or p.name.endswith(".dll"))
        for p in lib_dir.iterdir()
    )


class BinaryDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        return _has_bundled_native_lib()


cmdclass: dict[str, type] = {}
if _bdist_wheel is not None:

    class PlatformBdistWheel(_bdist_wheel):  # type: ignore[misc]
        def finalize_options(self) -> None:
            super().finalize_options()
            if _has_bundled_native_lib():
                self.root_is_pure = False

        def get_tag(self) -> tuple[str, str, str]:
            _py, _abi, plat = super().get_tag()
            if _has_bundled_native_lib():
                if sys.platform == "darwin" and plat.startswith("macosx_"):
                    target_ver = os.environ.get("MACOSX_DEPLOYMENT_TARGET", "14.0").replace(".", "_")
                    if plat.endswith("_arm64"):
                        plat = f"macosx_{target_ver}_arm64"
                    elif plat.endswith("_x86_64"):
                        plat = f"macosx_{target_ver}_x86_64"
                # Pure ctypes ABI (works across all Python 3.9+ interpreters on this OS/arch).
                return ("py3", "none", plat)
            return ("py3", "none", "any")

    cmdclass["bdist_wheel"] = PlatformBdistWheel


setup(distclass=BinaryDistribution, cmdclass=cmdclass)
