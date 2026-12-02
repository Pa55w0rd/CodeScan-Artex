from pathlib import Path


def download(request, base):
    requested = request.args["file"]
    return (Path(base) / requested).read_bytes()
