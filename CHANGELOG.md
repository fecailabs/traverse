# Changelog

## 0.1.0

Initial release.

- Depth driven traversal corpus with unix, windows, encoded, double, overlong, null
  and absolute families.
- Encoded traversal units `..%2f`, `..%5c`, `%2e%2e%2f`, `%252e%252e%252f`, `....//`,
  `..;/` and `%c0%ae%c0%ae/`, plus null byte suffixes `%00.php` and `%00.jpg`.
- Byte level encoders `url`, `double`, `overlong`, `nullphp` and `nulljpg` with depth
  variants derived from the payload's own traversal unit.
- Validate mode that decodes repeatedly, normalises overlong UTF-8 and reports escape
  levels, absolute override, style and null byte presence.
- Attack runner on core IO::Socket::INET with marker and status or length differential
  classification, fork based concurrency, suffix mode and request counting.
- JSON and text output, output to file, banner suppression with `-q`, and `--version`.
