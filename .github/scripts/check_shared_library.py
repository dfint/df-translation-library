import argparse
import ctypes
from pathlib import Path


def main() -> None:
    """Check that the packaged shared library loads and exports the patcher operations."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("library", type=Path)
    args = parser.parse_args()

    library = ctypes.CDLL(args.library.resolve())
    for name in (
        "patch_executable_file",
        "restore_executable",
        "clean",
        "restore_external_files",
        "translate_external_files",
    ):
        getattr(library, name)


if __name__ == "__main__":
    main()
