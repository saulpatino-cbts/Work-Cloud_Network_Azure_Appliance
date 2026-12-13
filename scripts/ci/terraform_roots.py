#!/usr/bin/env python3
"""Print every Terraform ROOT, one per line, as a path relative to the repository.

`300-validate.yml` loops over this output to `terraform init -backend=false`
and `terraform validate` each root. It used to enumerate four paths in a shell
`for` loop instead, while the #97 lock-file guard discovered them from the tree
-- two lists of the same thing with nothing reconciling them (issue #109).

That is not a style point. A new `environments/<env>/<stack>` would have been
*required* to carry a `.terraform.lock.hcl`, because the guard discovers it,
and never `fmt`-checked or `validate`d, because the loop did not know it
existed. The weaker treatment, applied silently, with the build green -- the
same shape as the `COSIGN_VERSION` pin that sat a release behind inside a job's
`env:` while every guard passed.

So discovery lives in `scripts/ci/tf_source.py`, the one reader every Terraform
guard uses, and this script is how a shell reaches it. The guard and the
workflow now answer "which roots are there?" with the same call.
`TerraformToolchainPinTests` measures that: it runs this workflow step's own
shell body against a stubbed `terraform` and requires the set of directories
the step actually reaches to EQUAL the discovered set.

`--with-tests` narrows the list to the roots that carry a Terraform test
suite, which is what `300`'s `terraform test` step loops over. That step
hardcoded two paths for the same reason the validate loop hardcoded four, and
would have skipped a new root's tests just as quietly. Terraform looks for
`*.tftest.hcl` in the root itself and in its `tests/` directory, so that is
what this looks for.

Output is sorted, LF-separated, posix-separated, and relative to the
repository root, so it is safe to read with `while IFS= read -r`. LF is
explicit: on Windows a bare `print` translates to CRLF, `read -r` keeps the
carriage return, and `terraform -chdir=<dir>\r` fails with "The filename,
directory name, or volume label syntax is incorrect" -- observed, not feared.
CI is Linux and would never have shown it, which is exactly the asymmetry this
repository has paid for before.

Exit status is 1 with nothing on stdout when discovery finds no root: a caller
that looped over an empty list would validate nothing, or test nothing, and
report success.

Standard library only: CI runs this with a bare `python3`.
"""

import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402


#: Where Terraform looks for a test suite, relative to the root it runs in.
TEST_DIRECTORY = "tests"
TEST_SUFFIX = ".tftest.hcl"


def has_tests(root):
    """True when Terraform would find a test suite in `root`."""
    directories = [root, root / TEST_DIRECTORY]
    return any(
        path.is_file() and path.name.endswith(TEST_SUFFIX)
        for directory in directories
        if directory.is_dir()
        for path in directory.iterdir()
    )


def discovered_roots(with_tests=False):
    """Each root as a posix path relative to the repository root."""
    return [
        str(PurePosixPath(root.resolve().relative_to(tf_source.ROOT).as_posix()))
        for root in tf_source.terraform_roots()
        if not with_tests or has_tests(root)
    ]


def main(argv, stream=None):
    stream = sys.stdout if stream is None else stream
    # LF regardless of platform: see the module docstring. A StringIO under
    # test has no `reconfigure`, and needs none -- it never translates.
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(newline="\n")
    with_tests = "--with-tests" in argv[1:]
    unknown = [argument for argument in argv[1:] if argument != "--with-tests"]
    if unknown:
        print("unknown argument(s): %s" % unknown, file=sys.stderr)
        return 2
    roots = discovered_roots(with_tests=with_tests)
    if not roots:
        print(
            "no Terraform root%s was discovered under %s"
            % (
                " with a test suite" if with_tests else "",
                tf_source.TERRAFORM.relative_to(tf_source.ROOT).as_posix(),
            ),
            file=sys.stderr,
        )
        return 1
    stream.write("\n".join(roots) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
