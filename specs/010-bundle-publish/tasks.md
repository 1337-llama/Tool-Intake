# Tasks 010

- [x] T1: `SuggestConfig` tests: roles from names and `format`, unrelated arguments left out, hostile tool and argument names stay valid YAML. (AC-2)
- [x] T2: `SuggestDeny` tests: hosts from events and the script, injection attempts dropped, no `allow`, empty set denies all. (AC-3)
- [x] T3: `Export` tests: files, no evidence, non-empty destination, `block`, missing fingerprints, symlink refused. (AC-4)
- [x] T4: `Publish` tests: layout, no git, no overwrite, `block` refused. (AC-5, AC-6)
- [x] T5: Docker round trip with Bulwark `enforce`, the bundle, the suggested config and deny rule. (AC-7)
- [x] T6: Catalog templates. (AC-8)
