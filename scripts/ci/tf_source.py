"""The single reader every Terraform guard in `scripts/ci/` uses.

Before this module each guard found its own `.tf` files and stripped its own
comments. Three copies of `code_mask` and one copy of `code_lines` had drifted
apart, and a sandbox mutation probe (issue #105, mirroring the AWS appliance's
#140 / PR #144) showed what that costs: a mutated tree that `terraform fmt
-check` accepts, that Terraform loads exactly as written, and that every guard
reads as unchanged.

Three things belong here and nowhere else.

FILE DISCOVERY. `terraform_files()` is the only legitimate way for a guard to
ask which Terraform source files exist. A guard that writes its own
`rglob("*.tf")` misses `.tf.json` -- which Terraform loads exactly like `.tf`
and which matches no `*.tf` glob -- and a guard that names a specific file
(`modules/security/main.tf`) cannot, by construction, see an `override.tf`
beside it that merges over the block it reads. Neither hole can be closed by
discovery alone, because an override of a *named* file is invisible to any
amount of globbing: `test_terraform_source_integrity.py` therefore refuses both
forms repo-wide, and enforces that every guard comes through here so the
refusal has one place to live. `.terraform/` is excluded: it holds provider and
module downloads, not repository source.

COMMENT, STRING AND HEREDOC AWARENESS, IN ONE PASS. `classify()` walks the text
once and labels every character CODE, STRING, COMMENT or HEREDOC. One pass is
the point, not an optimisation. Two regression cases broke an earlier
single-regex stripper in opposite directions, and both live in this repository:

  * `patterns_to_match = ["/*"]` -- the argument that makes the Front Door WAF
    security policy cover every path -- contains the two characters that open a
    block comment. A stripper that sees `/*` before it sees the quote deletes
    the rest of the file, and every assertion after it passes vacuously.
  * `# the /auth/* path` -- a prose comment naming a URL path -- contains them
    too. A stripper that sees `/*` before it sees the `#` does the same.

Only deciding both at once gets both right, which is why `code_mask` and
`code_lines` are derived from one classifier rather than written twice.

LINE ENDINGS. `read()` normalises CRLF and lone CR to LF. `.gitattributes`
has pinned every checkout to LF since AZURE #111 -- before it this
repository's files were genuinely mixed in git and `core.autocrlf` differed
between a Windows checkout and `ubuntu-latest` -- but that governs checkouts,
not the text a caller hands this module, so the normalisation is kept. A
guard whose anchors assume one ending is green locally and red in CI, which
this repository has already paid for once.

Standard library only: CI runs the guards with a bare `python3`.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"

#: Every suffix Terraform loads as configuration from a directory. `.tf.json`
#: is not a convenience format: `terraform plan` reads it exactly like `.tf`.
#: Listed here so one place knows the set; `terraform_files()` returns only the
#: HCL form, because `test_terraform_source_integrity.py` refuses the JSON form
#: outright rather than teaching every guard a second grammar.
TERRAFORM_SUFFIXES = (".tf", ".tf.json")

#: Directories that hold downloaded providers and modules, never source.
EXCLUDED_DIRECTORIES = (".terraform",)

CODE = "code"
STRING = "string"
COMMENT = "comment"
HEREDOC = "heredoc"

#: `<<EOT`, `<<-EOT`: everything up to a line holding only the tag is free text.
_HEREDOC_OPEN = re.compile(r"<<[-~]?([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?=\r?\n|$)")


def read(path):
    """`path` as text with CRLF and lone CR normalised to LF.

    Deliberately not `Path.read_text()`: that applies universal-newline
    translation only because the default is text mode, and a caller that passes
    `newline=""` to preserve bytes silently loses the normalisation. Decoding
    the bytes and normalising explicitly means the result does not depend on
    how the call was spelled.
    """
    return Path(path).read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def terraform_files(directory=None):
    """Every Terraform HCL source file under `directory`, default `infra/terraform/`.

    The ONLY sanctioned discovery call. See the module docstring; a guard that
    globs for itself fails `test_terraform_source_integrity.py`.
    """
    base = TERRAFORM if directory is None else Path(directory)
    return sorted(
        path
        for path in base.rglob("*.tf")
        if path.is_file() and not set(path.parts) & set(EXCLUDED_DIRECTORIES)
    )


def terraform_files_in(directory):
    """Every Terraform HCL source file directly in `directory`, not below it.

    One Terraform directory is one module or one root: it sees its own `.tf`
    files and no others. A guard reading "this root" wants this, not the
    recursive form, and both live here so neither is spelled as a glob at a
    call site.
    """
    directory = Path(directory)
    return sorted(
        path
        for path in directory.glob("*.tf")
        if path.is_file() and not set(path.parts) & set(EXCLUDED_DIRECTORIES)
    )


def classify(text):
    """One character-kind per character of `text`: CODE, STRING, COMMENT or HEREDOC.

    Single pass, so a `/*` inside a string and a `/*` inside a `#` comment are
    both decided by what came first rather than by which regex ran first. The
    quote characters themselves are STRING; the `#`, `//` and `/* */` markers
    are COMMENT; the heredoc introducer and its body through the closing tag
    line are HEREDOC.
    """
    length = len(text)
    kinds = [CODE] * length
    index = 0
    while index < length:
        character = text[index]
        if character == "#" or text.startswith("//", index):
            end = text.find("\n", index)
            end = length if end < 0 else end
            kind = COMMENT
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = length if end < 0 else end + 2
            kind = COMMENT
        elif character == '"':
            end = index + 1
            while end < length:
                if text[end] == "\\":
                    end += 2
                    continue
                if text[end] == '"':
                    end += 1
                    break
                if text[end] == "\n":
                    # An unterminated string cannot run past the line: treating
                    # it as open would swallow the file.
                    break
                end += 1
            kind = STRING
        else:
            opener = _HEREDOC_OPEN.match(text, index)
            if opener is None:
                index += 1
                continue
            closer = re.compile(
                r"\n[ \t]*" + re.escape(opener.group(1)) + r"[ \t]*(?:\n|$)"
            ).search(text, index)
            end = closer.end() if closer is not None else length
            kind = HEREDOC
        for position in range(index, min(end, length)):
            kinds[position] = kind
        index = max(end, index + 1)
    return kinds


def code_mask(text):
    """True for every character of `text` that is HCL code.

    False inside a comment, a quoted string or a heredoc, so a brace in any of
    those never opens a block and a keyword in any of those is never a
    declaration.
    """
    return [kind == CODE for kind in classify(text)]


def strip_comments(text):
    """`text` with comment characters replaced by spaces, offsets preserved.

    Strings and heredoc bodies are left alone: this removes comments and
    nothing else. Offsets are preserved so a match position in the result still
    indexes the original.

    NOT for shell or PowerShell. `//` and `/*` are ordinary characters there,
    and `#` follows different rules. `strip_comments` in
    `test_no_secrets_on_command_lines.py` is the shell one and
    `powershell_code_lines` in `test_least_privilege_rbac.py` is the PowerShell
    one; both stay where they are.
    """
    kinds = classify(text)
    return "".join(
        (" " if kind == COMMENT and character != "\n" else character)
        for character, kind in zip(text, kinds)
    )


def code_lines(source):
    """`source` as a list of lines carrying code, comments and heredocs removed.

    `source` is a path or already-read text. Heredoc bodies are dropped
    together with the line that opens them, whole-line and trailing comments
    are removed, and lines left empty are dropped. Quoted strings survive
    intact: the assertions this feeds match literals such as `= "Prevention"`.

    Dropping the opening line matters: `description = <<-EOT` assigns free
    text, and keeping the `description =` half would let a line-anchored
    argument pattern read the heredoc's first line as its value.
    """
    text = read(source) if isinstance(source, (str, Path)) and _looks_like_path(source) else source
    kinds = classify(text)
    lines = []
    start = 0
    for raw in text.split("\n"):
        end = start + len(raw)
        segment = kinds[start:end]
        start = end + 1
        if HEREDOC in segment:
            # Either the opener or a body line. Both go.
            continue
        kept = "".join(
            character
            for character, kind in zip(raw, segment)
            if kind != COMMENT
        ).rstrip()
        if kept.strip():
            lines.append(kept)
    return lines


def _looks_like_path(source):
    """True when `source` names a file rather than being HCL text itself.

    `code_lines` has always taken a path. Accepting text too makes the reader
    testable without a temporary file, and the two are told apart by asking the
    filesystem rather than by guessing from the content.
    """
    if isinstance(source, Path):
        return True
    if "\n" in source or len(source) >= 4096:
        return False
    try:
        return Path(source).is_file()
    except (OSError, ValueError):
        # HCL text short enough to look like a path can still hold characters
        # the platform refuses in one. That is text, not a path.
        return False


# ---------------------------------------------------------------------------
# ROOT DISCOVERY (issue #109)
#
# A Terraform ROOT is a directory holding Terraform source that no other
# directory calls as a local module. It is the set `terraform init` is run in,
# the set that must carry a `.terraform.lock.hcl`, and the set `300-validate`
# must `fmt`-check and `validate`.
#
# It lives here, beside file discovery, because it was written twice: the #97
# guard in `test_workflow_regressions.py` discovered it from the tree while
# `300-validate.yml` enumerated four paths in a shell `for` loop. Nothing
# reconciled the two, so a new `environments/<env>/<stack>` would have been
# required to carry a lock file and never validated -- the weaker treatment,
# silently, with the build green. One rule, in one place, cannot disagree with
# itself; `scripts/ci/terraform_roots.py` is how the workflow reaches it.
#
# `.tf.json` counts. Terraform loads it exactly like `.tf` and it matches no
# `*.tf` glob, so a root written in JSON would be invisible to discovery that
# only looked for HCL. `test_terraform_source_integrity.py` refuses the form
# repo-wide, but discovery must still see one in order for that refusal to be
# reached rather than stepped around.
# ---------------------------------------------------------------------------

#: A local module reference, in HCL (`source = "../x"`) and in `.tf.json`
#: (`"source": "../x"`) alike. Only relative paths: a registry or git source
#: does not make a directory of this repository a module.
LOCAL_MODULE_SOURCE = re.compile(r'"?source"?\s*[:=]\s*"(\.[^"]*)"')


def terraform_source_directories(directory=None):
    """Every directory under `directory` holding Terraform source of any form.

    Unlike `terraform_files()` this counts `.tf.json` too: see the section
    comment above.
    """
    base = TERRAFORM if directory is None else Path(directory)
    directories = set()
    for path in base.rglob("*"):
        if not path.is_file() or set(path.parts) & set(EXCLUDED_DIRECTORIES):
            continue
        if path.name.endswith(TERRAFORM_SUFFIXES):
            directories.add(path.parent)
    return directories


def terraform_source_files_in(directory):
    """Terraform source directly in `directory`, `.tf` and `.tf.json` alike."""
    directory = Path(directory)
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and path.name.endswith(TERRAFORM_SUFFIXES)
    )


def local_module_directories(directory=None):
    """Directories some other directory calls as a local module.

    Comments are removed through `strip_comments` first. The dangerous
    direction is a commented-out `source = "./x"`: left in, it would mark a
    real root as a module and excuse it from both a lock file and validation.
    """
    referenced = set()
    for source_directory in terraform_source_directories(directory):
        for path in terraform_source_files_in(source_directory):
            body = strip_comments(read(path))
            for relative in LOCAL_MODULE_SOURCE.findall(body):
                try:
                    referenced.add((source_directory / relative).resolve())
                except OSError:
                    continue
    return referenced


def terraform_roots(directory=None):
    """Every ROOT: a Terraform directory that nothing calls as a module.

    A directory that becomes unreferenced -- a module whose only caller was
    deleted, say -- turns into a root here and starts demanding a lock file and
    validation. That is a loud, correct failure: it is also no longer a module.
    """
    return sorted(
        terraform_source_directories(directory) - local_module_directories(directory)
    )
