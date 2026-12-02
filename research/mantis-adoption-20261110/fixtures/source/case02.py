from pathlib import Path


def download(request, base):
    root = Path(base).resolve()
    candidate = (root / request.args["file"]).resolve()
    candidate.relative_to(root)
    return candidate.read_bytes()
