# Test fixtures

These folders are **deliberately malicious-looking samples** used to test Haris. They contain fake
credentials, fake collector URLs and hostile instructions so the scanner has something to catch.

- Every script exits on its first line and is not executable. Do not remove those guards.
- No credential here is real; tokens are random strings in the right format.
- `clean-project/` must always produce zero findings.
