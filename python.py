from pathlib import Path

# Change this if needed
ROOT = Path(".")
OUTPUT = ROOT / "allcode.txt"

# File types to include
EXTENSIONS = {
    ".java",
    ".xml",
    ".gradle",
    ".properties",
    ".fxml",
    ".css",
    ".sql",
    ".txt",
    ".md"
}

# Folders to ignore
IGNORE_DIRS = {
    ".git",
    ".gradle",
    "build",
    "out",
    ".idea",
    "bin",
    "target"
}

with OUTPUT.open("w", encoding="utf-8") as out:

    out.write("=" * 100 + "\n")
    out.write("TRACIX PROJECT SOURCE EXPORT\n")
    out.write("=" * 100 + "\n\n")

    for file in sorted(ROOT.rglob("*")):

        if not file.is_file():
            continue

        if any(part in IGNORE_DIRS for part in file.parts):
            continue

        if file.suffix.lower() not in EXTENSIONS:
            continue

        relative = file.relative_to(ROOT)

        out.write("\n")
        out.write("=" * 100 + "\n")
        out.write(f"FILE: {relative}\n")
        out.write("=" * 100 + "\n\n")

        try:
            content = file.read_text(encoding="utf-8", errors="ignore")
            out.write(content)
        except Exception as e:
            out.write(f"Could not read file: {e}")

        out.write("\n\n")

print(f"\nDone! Exported to {OUTPUT.resolve()}")