import os
import pyzon

with open("build.zig.zon", encoding="utf-8") as source:
    manifest = pyzon.load(source)
with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
    for field in ("version", "minimum_zig_version"):
        print(f"{field}={manifest[field]}", file=output)
