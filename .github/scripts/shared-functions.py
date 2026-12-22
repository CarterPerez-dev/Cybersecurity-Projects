"""
©AngelaMos | 2026
shared-functions.py

Checks that the installers have one text per shared function

Every installer has to work on its own when it is piped into bash, so each one
carries a copy of the functions below. A repair that only reaches some of the
copies leaves the mistake in the others. An installer may leave out what it does
not need. Foundations are written to be read and have shorter forms. A few others
need a form of their own: portia also runs where nothing can be installed, tlsfp
looks for older copies where cargo puts them, and the clone of cre and zingela
has one more folder that their installers are started in.

Some functions are only the same within a family of installers, such as those
that build a program in Go. And a function that nobody calls protects nobody.
"""

import difflib
import re
import sys
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PATTERNS = ("PROJECTS/*/*/install.sh", "PROJECTS/*/*/*/install.sh")
SHARED = (
    "add_to_path_in",
    "add_to_path_of_fish",
    "caller_can_open",
    "can_unpack",
    "can_write_all_of",
    "clone_at_hand",
    "clone_repo",
    "download",
    "fetch_go",
    "fetch_rust",
    "finish",
    "folder_of_zshrc",
    "ignores_capabilities",
    "is_for_everybody",
    "is_ours",
    "leave_the_home_that_sudo_kept",
    "leave_the_settings_of_the_user",
    "make_tmp_dir",
    "need_install_dir",
    "need_our_folders",
    "older_copy_hint",
    "others_can_change",
    "owner_of",
    "pacman_install",
    "path_hint",
    "send_to_the_owner",
    "sha256_of",
    "stopped",
    "wire_path",
)
OWN_FORMS = {
    "PROJECTS/foundations/": set(SHARED),
    "PROJECTS/advanced/zig-stateless-scanner/": {"clone_at_hand"},
    "PROJECTS/intermediate/credential-rotation-enforcer/": {"clone_at_hand"},
    "PROJECTS/intermediate/ja3-ja4-tls-fingerprinting/": {"older_copy_hint"},
    "PROJECTS/intermediate/secrets-scanner/": {"fetch_go"},
}

GO = (
    "PROJECTS/advanced/honeypot-network",
    "PROJECTS/beginner/steganography-multi-tool",
    "PROJECTS/beginner/systemd-persistence-scanner",
    "PROJECTS/intermediate/sbom-generator-vulnerability-matcher",
    "PROJECTS/intermediate/security-news-scraper",
)
GO_WITH_FORMS_OF_THEIR_OWN = (
    "PROJECTS/intermediate/chaos-engineering-tool",
    "PROJECTS/intermediate/secrets-scanner",
)
OWN_CLONE = (
    "PROJECTS/beginner/steganography-multi-tool",
    "PROJECTS/beginner/systemd-persistence-scanner",
    "PROJECTS/intermediate/chaos-engineering-tool",
    "PROJECTS/intermediate/security-news-scraper",
)
CLONE_OF_ALL_PROJECTS = (
    "PROJECTS/advanced/honeypot-network",
    "PROJECTS/advanced/rveng",
    "PROJECTS/advanced/zig-stateless-scanner",
    "PROJECTS/beginner/firewall-rule-engine",
    "PROJECTS/beginner/hash-cracker",
    "PROJECTS/intermediate/credential-enumeration",
    "PROJECTS/intermediate/ja3-ja4-tls-fingerprinting",
    "PROJECTS/intermediate/sbom-generator-vulnerability-matcher",
)
RELEASES = (
    "PROJECTS/beginner/steganography-multi-tool",
    "PROJECTS/intermediate/security-news-scraper",
)
ONE_BINARY = (
    *GO,
    "PROJECTS/advanced/zero-day-vulnerability-scanner",
    "PROJECTS/beginner/hash-cracker",
    "PROJECTS/intermediate/ja3-ja4-tls-fingerprinting",
    "PROJECTS/intermediate/secrets-scanner",
)
ONE_BINARY_OF_V_OR_CRYSTAL = (
    "PROJECTS/beginner/firewall-rule-engine",
    "PROJECTS/intermediate/credential-rotation-enforcer",
)
FAMILIES = {
    "build_from_source": [GO],
    "install_binary": [ONE_BINARY,
                       ONE_BINARY_OF_V_OR_CRYSTAL],
    "need_toolchain": [GO + GO_WITH_FORMS_OF_THEIR_OWN],
    "resolve_project": [OWN_CLONE,
                        CLONE_OF_ALL_PROJECTS],
    "try_prebuilt": [RELEASES],
}

FUNCTION = re.compile(
    r"^(?P<name>\w+)\(\) *(?:\{[^\n]*\}|\{\n.*?^\}[^\n]*)$",
    re.MULTILINE | re.DOTALL,
)


def all_installers() -> list[Path]:
    """
    Returns every installer of the repository
    """
    return [path for pattern in PATTERNS for path in sorted(ROOT.glob(pattern))]


def functions_of(installer: Path) -> dict[str, str]:
    """
    Returns the text of each function in an installer
    """
    found = FUNCTION.finditer(installer.read_text(encoding = "utf-8"))
    return {m["name"]: m[0] for m in found}


def names_for(installer: Path) -> set[str]:
    """
    Returns the functions that an installer has in common with all others
    """
    shared = set(SHARED)
    for folder, names in OWN_FORMS.items():
        if installer.is_relative_to(ROOT / folder):
            shared -= names
    return shared


def is_one_text(name: str, copies: dict[Path, str]) -> bool:
    """
    Prints every copy that differs from the one most installers have
    """
    forms: dict[str, list[str]] = defaultdict(list)
    for installer, text in copies.items():
        forms[text].append(str(installer.relative_to(ROOT)))
    if len(copies) < 2:
        print(f"{name}: in {len(copies)} installer(s), so nothing is compared")
        return False
    usual, *others = sorted(forms.items(), key = lambda form: -len(form[1]))
    for text, installers in others:
        print(f"{name} in {', '.join(installers)} is not the usual one:")
        print(
            *difflib.unified_diff(
                usual[0].split("\n"),
                text.split("\n"),
                usual[1][0],
                installers[0],
                lineterm = "",
            ),
            sep = "\n",
        )
    return not others


def calls_all_it_has(installer: Path) -> bool:
    """
    Prints every function that an installer has and never calls
    """
    text = installer.read_text(encoding = "utf-8")
    code = re.sub(r"^\s*#.*$", "", text, flags = re.MULTILINE)
    never = [
        name for name in functions_of(installer)
        if not re.search(rf"(?<![\w-]){name}(?![\w-]|\(\))", code)
    ]
    if never:
        print(f"{installer.relative_to(ROOT)} never calls {', '.join(never)}")
    return not never


def in_one_of(folders: tuple[str, ...], installer: Path) -> bool:
    """
    Returns whether an installer lies in one of these folders
    """
    return any(installer.is_relative_to(ROOT / folder) for folder in folders)


def main() -> int:
    """
    Compares the copies and returns 1 when something is wrong
    """
    functions = {path: functions_of(path) for path in all_installers()}
    results = [calls_all_it_has(path) for path in functions]
    for name in SHARED:
        having = [path for path in functions if name in functions[path]]
        copies = {
            path: functions[path][name]
            for path in having
            if name in names_for(path)
        }
        results.append(is_one_text(name, copies))
    for name, families in FAMILIES.items():
        for family in families:
            members = [path for path in functions if in_one_of(family, path)]
            copies = {path: functions[path].get(name, "") for path in members}
            results.append(is_one_text(name, copies))
    if not all(results):
        return 1
    compared = len(results) - len(functions)
    print(f"{len(functions)} installers, {compared} shared functions, one text each")
    return 0


if __name__ == "__main__":
    sys.exit(main())
