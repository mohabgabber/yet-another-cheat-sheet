# YARA by example

Run these commands in PowerShell from the folder containing this README. The included `yara.exe` is YARA 4.6.0.

## First scan

```powershell
.\starting_point\yara.exe -s .\starting_point\1-writing-rules.yar .\starting_point\check-against-this.txt
```

You should see `STRUCTURE_OF_RULE` and `NO_META_RULE`. The `-s` option prints each visible matching string, its identifier, and its offset in hex. For example, `0x0:$a: hello` shows that `hello` starts at the first byte. A successful scan with no rule output means no rule matched. A compiler error prevents the scan. A performance warning can still appear on a successful scan.

## Try the other lessons

```powershell
.\starting_point\yara.exe -s .\starting_point\2-string-modifiers.yar .\starting_point\fixtures\string-modifiers.bin
.\starting_point\yara.exe -s .\starting_point\3-regular-expressions.yar .\examples\fixtures\match.txt
.\starting_point\yara.exe -s .\starting_point\4-hexadecimal.yar .\starting_point\fixtures\hex-patterns.bin
.\starting_point\yara.exe .\starting_point\5-using-modules.yar .\starting_point\fixtures\elf-header.bin
.\starting_point\yara.exe .\starting_point\5-using-modules.yar "$env:WINDIR\System32\whoami.exe"
.\starting_point\yara.exe -s .\starting_point\6-writing-conditions.yar .\starting_point\check-against-this.txt
```

- **Modifiers.** The fixture contains one example for each modifier in the rule. `-s` shows `$a` through `$f`. The `private` modifier hides `$g` from this output.

  `wide` puts a `00` after each byte of the search string, which matches ASCII text stored as UTF-16LE. `"Hi"` searches for `48 69`, `"Hi" wide` searches for `48 00 69 00`, and `"Hi" ascii wide` searches for either.

- **Regex.** `REGEX_WITH_LITERAL_PREFIX` finds `LAB-042`. Run the same rule file on `check-against-this.txt` to see how the broader regex also picks up `Mohabd`.
- **Hex.** The fixture matches `$h1` through `$h4`. The last match contains a two-byte gap. YARA warns about some of the short byte patterns.
- **Modules.** The synthetic ELF header matches the ELF rule. The Windows system executable matches the PE rule. Try either rule on the plain text fixture to see an empty result.
- **Conditions.** Both rules match `check-against-this.txt`. Try changing `#greeting == 1` to `#greeting == 2`, then scan again to see which rule stops matching.

## Reduce a false positive

```powershell
.\starting_point\yara.exe -s .\examples\2-detection-exercise.yar .\examples\fixtures
```

| File | Broad rule | Tuned rule |
|---|---|---|
| `match.txt` | Matches | Matches |
| `near-match.txt` | Matches | |
| `no-match.txt` | | |

The broad rule flags anything containing `LABCFG/1`, including the near-match with just one setting. The tuned rule checks for a header at byte zero and at least two distinct settings. Change `2 of ($setting_*)` to `1 of ($setting_*)` and rerun the scan to see the false positive return.

`examples/1-trojan-sinowal.yar` is an additional rule-reading example. It uses a parsed PDB path as a condition because the original `$pdb` string was missing. Its recorded SHA-256 is metadata. The exercise above uses synthetic files, and the tutorial includes no Sinowal sample for validating that historical rule.

[YARA command-line guide](https://yara.readthedocs.io/en/stable/commandline.html) · [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)

## License

Original project material is licensed under the [GNU General Public License, version 3 only](LICENSE) (GPL-3.0-only). See the [copyright notice and scope](COPYRIGHT.md).
