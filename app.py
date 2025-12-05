from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import subprocess
import os

KESL_CONTROL = "/opt/kaspersky/kesl/bin/kesl-control"
BASE_DIR = "/srv/exchange"

app = FastAPI(title="KESL HTTP gateway (no auth)")

class ScanRequest(BaseModel):
    path: str


def is_allowed_path(path: str) -> bool:
    real = os.path.realpath(path)
    base = os.path.realpath(BASE_DIR)
    return real.startswith(base + os.sep)


@app.post("/scan")
def scan_file(req: ScanRequest):
    file_path = req.path

    if not is_allowed_path(file_path):
        raise HTTPException(status_code=400, detail="Path is not allowed")

    if not os.path.isfile(file_path):
        raise HTTPException(status_code=404, detail="File not found")

    try:
        result = subprocess.run(
            [KESL_CONTROL, "--scan-file", file_path],
            capture_output=True,
            text=True,
            timeout=300
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=500, detail="Scan timeout")

    exit_code = result.returncode

    if exit_code == 0:
        status = "clean"
    elif exit_code == 72:
        status = "infected"
    else:
        status = "error"

    return {
        "Status": status,
        "ExitCode": exit_code,
        "StdOut": result.stdout,
        "StdErr": result.stderr,
        "File": file_path,
    }
