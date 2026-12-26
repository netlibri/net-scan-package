# SPDX-License-Identifier: GPL-3.0-or-later
"""The file with the AI model: choose, download, check and remove it.

It is too large for the package, so a small service without any other rights downloads it after the setup. Its fingerprint is part of
this program and not of the updates, because instructions and answer checks are only tested with this exact file."""
import hashlib
import json
import os
import shutil
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import config
from .policy import Invalid, need

HOME = Path("/var/lib/cnd-qwen")
ENGINE = Path("/usr/lib/cnd-qwen/llama-server")
LIMITS = (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"))  # Newer and older systems.
NAME, SIZE = "Qwen3.5 4B", 2648593216
SHA256 = "a9d0a3e1d8c91732a3812becd31f8d4a8ff57414903f226306069f0437e2ac50"
URL = "https://registry.ollama.ai/v2/library/qwen3.5/blobs/sha256:" + SHA256
MEMORY = 7_000_000_000  # What a machine sold with 8 GB really reports is a little less.
SPARE = 5_000_000_000  # Disk space that stays free for traffic history and logs.
BLOCK = 1 << 20


def file():
    return HOME / "model.gguf"


def memory():
    """Memory of this machine, or of the container that it is."""
    have = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    for limit in LIMITS:
        try:
            have = min(have, int(limit.read_text()))
        except (OSError, ValueError):  # No limit, which is written as "max".
            pass
    return have


def why_not():
    """Why this machine should not run the model, or None."""
    if not ENGINE.exists():
        return "this package was built without the engine for this kind of processor"
    if memory() < MEMORY:
        return f"{NAME} needs a machine with 8 GB of memory, and this one has {memory() / 1e9:.1f} GB"
    here = next(p for p in (HOME, *HOME.parents) if p.exists())
    part = HOME / "model.part"
    left = 0 if file().exists() else SIZE - (part.stat().st_size if part.exists() else 0)
    if shutil.disk_usage(here).free < left + SPARE:
        return f"it needs {(left + SPARE) / 1e9:.0f} GB of free disk space, and there is {shutil.disk_usage(here).free / 1e9:.0f} GB"
    return None


def declined(yes=None):
    """Whether the user has said no to the model. An answer is remembered, so that a later setup does not bring it back."""
    mark = HOME / "declined"
    if yes:
        HOME.mkdir(mode=0o755, exist_ok=True)
        mark.touch()
    elif yes is False:
        mark.unlink(missing_ok=True)
    return mark.exists()


def note(**state):
    config.save(HOME / "status.json", json.dumps(state) + "\n", 0o644)


def progress():
    """What the download is doing, in words for the user, or None if there is nothing to say."""
    if file().exists():
        return None
    try:
        state = json.loads((HOME / "status.json").read_text())
        percent = 100 * state["done"] // SIZE
        return (f"{NAME} is being downloaded, {percent}% of {SIZE / 1e9:.1f} GB." if not state.get("problem") else
                f"The download of {NAME} stopped at {percent}%: {state['problem']}. It is tried again by itself.")
    except (OSError, ValueError, KeyError, TypeError):
        return None


def checked(path):
    """Whether a file is the model that we tested."""
    seen = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(BLOCK):
            seen.update(block)
    return seen.hexdigest() == SHA256


def source():
    """Where to get it. A package made for one central service can name a copy. The fingerprint is the same everywhere."""
    try:
        return config.web_page(json.loads(config.PACKAGED.read_text())["model"], "model")
    except (OSError, ValueError, KeyError, TypeError):
        return URL


def fetch(url=None):
    """Download the model, carrying on where an earlier attempt stopped, and put it in place only if it is the right file."""
    if file().exists():
        return
    part = HOME / "model.part"
    done = part.stat().st_size if part.exists() else 0
    try:
        if done < SIZE:
            ask = urllib.request.Request(url or source(), headers={"User-Agent": "netlibri", **({"Range": f"bytes={done}-"} if done else {})})
            with urllib.request.urlopen(ask, timeout=60, context=ssl.create_default_context()) as reply:
                if done and reply.status != 206:  # This server starts again from the beginning.
                    done = 0
                last = 0.0
                with open(part, "ab" if done else "wb") as out:
                    while block := reply.read(BLOCK):
                        out.write(block)
                        done += len(block)
                        need(done <= SIZE, "the file is larger than expected")
                        if time.monotonic() - last > 2:
                            last = time.monotonic()
                            note(done=done)
        need(done == SIZE, "the connection ended early")
        note(done=done)
    except Invalid as err:
        if done > SIZE:
            part.unlink()
        note(done=min(done, SIZE), problem=str(err))
        raise
    except urllib.error.HTTPError as err:
        note(done=done, problem=f"the server answered with status {err.code}")
        raise
    except OSError as err:
        note(done=done, problem=str(getattr(err, "reason", err))[:120])
        raise
    if not checked(part):
        part.unlink()
        note(done=0, problem="the file was not the one we tested, so it was deleted")
        raise Invalid("the downloaded file is not the model that NetLibri has tested")
    place(part)


def place(part):
    part.chmod(0o644)
    part.replace(file())
    (HOME / "status.json").unlink(missing_ok=True)


def add(path):
    """Use a file that the user already has. The copy is checked, so that it cannot change afterwards."""
    HOME.mkdir(mode=0o755, exist_ok=True)
    new = HOME / "model.new"
    try:
        new.unlink(missing_ok=True)
        with open(path, "rb") as old, open(new, "xb") as out:  # Never through a link: this runs with full rights in a service's folder.
            shutil.copyfileobj(old, out, BLOCK)
        need(checked(new), "this is not the model file that NetLibri has tested")
        place(new)
    finally:
        new.unlink(missing_ok=True)


def remove():
    for name in ("model.gguf", "model.part", "status.json"):
        (HOME / name).unlink(missing_ok=True)
