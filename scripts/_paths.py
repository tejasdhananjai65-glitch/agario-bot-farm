"""Repository-relative path helpers for the analysis scripts.

Every script in this directory used to hardcode absolute paths into the
original research machine (``C:\\works\\...`` and a OneDrive folder).  Those
paths are replaced by the anchors below so that a fresh clone reads sensibly.

Layout expected by the scripts::

    <repo root>/
      scripts/          <- this file
      docs/             <- the write-ups
      samples/          <- third-party inputs you supply (git-ignored)
      captures/         <- packet captures you supply (git-ignored)
      out/              <- generated output (git-ignored)

Third-party inputs are NOT committed to this repository: the APKs, native
libraries and DEX dumps analysed here are other people's copyrighted
artefacts.  Drop them into ``samples/`` before running the scripts.
"""

from pathlib import Path
import os

#: Repository root — the parent of ``scripts/``.
REPO_ROOT = Path(__file__).resolve().parents[1]

#: Where you place the third-party inputs (git-ignored, see .gitignore).
#: Override with the AGARIO_SAMPLES_DIR environment variable if your copies
#: live somewhere else (e.g. a decrypted APK directory on another volume).
SAMPLES_DIR = Path(
    os.environ.get("AGARIO_SAMPLES_DIR", REPO_ROOT / "samples")
).expanduser().resolve()

#: Where you place the packet captures (git-ignored, see .gitignore).
#: Override with the AGARIO_CAPTURES_DIR environment variable.
CAPTURES_DIR = Path(
    os.environ.get("AGARIO_CAPTURES_DIR", REPO_ROOT / "captures")
).expanduser().resolve()

#: Where the scripts write their output (git-ignored, see .gitignore).
OUT_DIR = REPO_ROOT / "out"

#: The modded APK that carries the injected ``com.android.support`` bot classes.
SHARKMOD_APK = SAMPLES_DIR / "SharkMod_1.8.8.apk"

#: The stock Agar.io APK as installed on the test device.
INSTALLED_AGAR_APK = SAMPLES_DIR / "installed_agar.apk"

#: Name of the DEX inside the APK that holds the bot classes.
BOT_DEX_NAME = "classes13.dex"

#: The extracted bot DEX.
BOT_DEX_FILE = SAMPLES_DIR / BOT_DEX_NAME

#: The obfuscated engine native library.
ENGINE_SO = SAMPLES_DIR / "engine_arm64.so"

#: Output directory for the extracted DEX.
DEX_OUT_DIR = OUT_DIR / "dex_out"

#: Output directory for the per-library ASCII string dumps.
SO_STRINGS_DIR = OUT_DIR / "so_strings"

#: Output file for the filtered DEX string pool.
DEX13_ALL_FILE = OUT_DIR / "dex13_all.txt"

#: Optional local copy of the 16-byte static login key used to verify the
#: captured ``mt=120`` handshake blobs (see ``scripts/cred/``).
#:
#: The key is live credential material and is **never committed** -- this file
#: lives inside the git-ignored ``samples/`` directory.  The
#: ``AGARIO_LOGIN_KEY`` environment variable takes precedence over it.
LOGIN_KEY_FILE = SAMPLES_DIR / "login_key.txt"


def require(path):
    """Return *path* as a :class:`Path`, or exit with an actionable message.

    Used for the third-party inputs, which are deliberately absent from the
    repository.  Failing loudly here is much friendlier than a ``FileNotFound``
    traceback from deep inside androguard.
    """
    p = Path(path)
    if not p.exists():
        raise SystemExit(
            f"missing input: {p}\n"
            f"\n"
            f"This repository ships the analysis scripts only — the APK, DEX and\n"
            f"native libraries they read are third-party artefacts and are not\n"
            f"committed.  Place them in:\n"
            f"    {SAMPLES_DIR}\n"
            f"\n"
            f"and re-run.  See scripts/README.md for the expected filenames."
        )
    return p


def ensure_dir(path):
    """Create *path* (and parents) if needed and return it."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p
