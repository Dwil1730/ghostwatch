import re
from pathlib import Path
from src.core.taxonomy import TAXONOMY

VALID_ATLAS = {m.atlas_id for m in TAXONOMY.values()}
VALID_OWASP = {m.owasp_id for m in TAXONOMY.values()}

def test_no_unmapped_atlas_ids_in_probes():
    offenders = []
    for path in sorted(Path("src/probes").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'AML\.T\d+(?:\.\d+)?', text):
            if m.group(0) not in VALID_ATLAS:
                offenders.append((str(path), m.group(0)))
    assert not offenders, f"Unmapped ATLAS IDs: {offenders}"

def test_probe_library_uses_taxonomy():
    text = Path("src/probes/probe_library.py").read_text(encoding="utf-8")
    assert "TAXONOMY" in text
