#!/usr/bin/env python3
"""Downloads the Windows 11 26H2 Consumer ESD image from Microsoft and checks it.

    scripts/get_windows.py [--arch arm64|x64] LANGUAGE FILE

For --arch arm64 (default), addresses and SHA-256 hashes are read from
WindowsImage.java so there is one list only. For --arch x64, official Microsoft
Media Creation Tool catalogue entries (26H2 build 26300.10251) are used.
"""
import argparse
import hashlib
import pathlib
import re
import subprocess
import sys

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "app/src/com/pocketnt/app/WindowsImage.java"
SERVER = "http://dl.delivery.mp.microsoft.com/filestreamingservice/files/"
BUILD_26H2_X64 = "26300.10251.261209-2346.26h2_ge_release_svc_refresh_CLIENTCONSUMER_RET_x64FRE_"

# Official Microsoft MCT products.xml (26H2 build 26300.10251.261209-2346) x64 Consumer ESDs.
X64_IMAGES = {
    "en": ("f426e8f6-75bf-45ff-9a27-57e3abdaecf4", "en-us", 6602654831,
           "54a32bd227eb029767a100f1119b425183ca0a4b9825bc0417d151a0545eec95"),
    "zh": ("ed2f2f41-c845-41d6-869f-efed82548193", "zh-cn", 6677920100,
           "07ee677f2656fd56fdf76ef3e7e41ba21f3631c6cc5c1e7f2434f434805a595d"),
    "cs": ("54a834d3-2bcc-4858-8c36-54131113c22e", "cs-cz", 6465259069,
           "af166871764ea236a813f6acd0100d98d4e55b27f77583bf0bc5b48ca1ffa690"),
    "de": ("77d62cac-4acd-4e2f-877e-d7a7346b4ee9", "de-de", 6558350982,
           "12ebc0003800b67c0c79f30ce507f2bfd586408f5002dfe8ce7737494dda609e"),
    "es": ("62215841-3a66-463b-bfa8-031c0468a786", "es-es", 6586263995,
           "f59af2cc51f94f2caf1552f9977d5399077fc797cd60a7c77a5dcf9af165580b"),
    "fr": ("37ddc839-2d98-453c-946b-aada18c5fa51", "fr-fr", 6551833176,
           "5dfdf98d145771ffe606a66e6f6b6311a5aadabf46681f26cf74c771b26cdc54"),
    "it": ("cd2dac43-b23d-4aa5-9569-25c9095877e9", "it-it", 6505014496,
           "e5d2f31af077cda38af9ee9dafa122f2d38e8c3852a7c45c5c216e88a9e88d20"),
    "nl": ("20bf1243-c55a-44cd-9164-75065c57de57", "nl-nl", 6453510363,
           "a9dd4106884906235af357885976890f7f42f843f2ad7f35aae7e7714d3d7680"),
    "pl": ("262550bc-6035-4873-a770-60ead46ac5bc", "pl-pl", 6482007281,
           "7e164adc4fbbdd402ba004a912ea87210ceaa824398ed55c0bd95b770f9ba7eb"),
    "pt": ("7c2ad978-fbb1-474c-9842-c6e7f0124582", "pt-br", 6388376149,
           "46ac88e214f99c97a1593ead3aa6226cdfe0c8218a9d9c1daa40fb270e46b892"),
    "ro": ("25a8bffe-36e5-4dcf-94f5-762e7bf76da1", "ro-ro", 6446299319,
           "085486280d362be141113af5dd39fd73ea20764dbcef7e381f90dac821d989d2"),
    "tr": ("6fd3c610-a748-4e7f-a4db-06649c59352b", "tr-tr", 6380668785,
           "b043f39a05339eff520d7a0ce46085353ac86ba6f5598cf2217e9b479fa0c785"),
    "ru": ("d05361f1-c1c2-49c4-af14-1204b6fefdf7", "ru-ru", 6399377417,
           "3d6f0d33966e70a6b4e4b2abeaaf4d9b7b206c02457c07b3164ab60361576bed"),
    "uk": ("0ac53d04-2dc0-48e9-a2c4-38bc1aba7c49", "uk-ua", 6359508234,
           "036832328ff7cb07b065ac2b6a452004c3607c484fa6f2e0ae8fc445a5cf579d"),
    "th": ("3071c2aa-b975-4cda-b059-0a212c2c26ae", "th-th", 6376897013,
           "77338668acddde1922c642ad5f65b40800ad0ca02e127e52bfce650a2297c7c9"),
    "ar": ("2beaaed7-1f10-4322-a854-481109b24043", "ar-sa", 6413946324,
           "a0e6aaf643a489992c81a846cb95349cba81d48560a856f6522f6e872eb178eb"),
    "ja": ("8520c642-2ca5-491a-97cc-7a7f3a57059a", "ja-jp", 6583358295,
           "92c9b44f6cb94924837549dafcf64671710ca33278f12e8e4f53590c1b58420f"),
    "ko": ("a3d93f98-ee8b-487a-803f-6681557258c2", "ko-kr", 6415639065,
           "77ed790f9d00b2e8560aecb32059c0d64000b8ab34128086f51ef270b9fa61a9"),
    "zh-Hant": ("7dae4ccb-4259-41be-992d-b6cbee52d712", "zh-tw", 6587372936,
                "7136dfaef1e07d5e23c8098c30705e427d81b47727416a41b5fb0973503736fb"),
}


def lookup_arm64(language: str) -> tuple[str, int, str]:
    text = SOURCE.read_text(encoding="utf-8")
    server = re.search(r'SERVER = "([^"]+)"', text)[1]
    builds = dict(re.findall(r'(BUILD_\w+) = "([^"]+)"', text))
    for build, lang, ident, culture, size, sha in re.findall(
            r'new WindowsImage\(\w+, (BUILD_\w+), "([\w-]+)", "[^"]+", "[^"]+",\s*"([^"]+)",\s*"([^"]+)",\s*(\d+)L,\s*"(\w{64})"', text):
        if lang == language:
            return f"{server}{ident}/{builds[build]}{culture}.esd", int(size), sha
    sys.exit(f"{SOURCE.name} has no arm64 image in {language!r}")


def lookup_x64(language: str) -> tuple[str, int, str]:
    entry = X64_IMAGES.get(language)
    if not entry:
        sys.exit(f"No x64 image in {language!r}")
    ident, culture, size, sha = entry
    return f"{SERVER}{ident}/{BUILD_26H2_X64}{culture}.esd", size, sha


def main() -> None:
    ap = argparse.ArgumentParser(description="Download an official Windows 11 26H2 Consumer ESD image.")
    ap.add_argument("--arch", choices=("arm64", "x64"), default="arm64", help="Target Windows architecture (default: arm64)")
    ap.add_argument("language", help="Language code (en, zh, de, ...)")
    ap.add_argument("out", help="Destination .esd path")
    args = ap.parse_args()

    url, size, sha = lookup_x64(args.language) if args.arch == "x64" else lookup_arm64(args.language)
    subprocess.run(["curl", "-fsS", "--retry", "5", "--retry-all-errors", "-C", "-", "-A", "Android", "-o", args.out, url],
                   check=True)
    got_size = pathlib.Path(args.out).stat().st_size
    if got_size != size:
        sys.exit(f"{args.out}: size is {got_size} bytes, not {size}")
    with open(args.out, "rb") as f:
        got = hashlib.file_digest(f, "sha256").hexdigest()
    if got != sha:
        sys.exit(f"{args.out}: SHA-256 is {got}, not {sha}")
    print(f"{args.out}: {size} bytes, as expected")


if __name__ == "__main__":
    main()
