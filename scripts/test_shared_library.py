import argparse
import ctypes
from pathlib import Path


def main() -> None:
    """Check that the packaged shared library loads and exports the patcher operations."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("library", type=Path)
    args = parser.parse_args()

    path = args.library.resolve()
    library = ctypes.CDLL(str(path))
    for name in (
        "patch_executable_file",
        "restore_executable",
        "clean",
        "restore_external_files",
        "translate_external_files",
    ):
        getattr(library, name)
    print(f"Loaded {path.name} and verified all patcher exports.")


if __name__ == "__main__":
    main()
