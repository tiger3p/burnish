# Burnish BMO-ko External Tokenizer Plugin

Dynamic tokenizer plugin (`WIMBLE_TOKENIZER_PLUGIN_ABI_VERSION = 1`) wrapping [`tiger3p/bmo-ko`](https://github.com/tiger3p/bmo-ko) (`v0.1.8`) for Burnish.
Built strictly outside `src/core/` so Wimble remains 100% pure Zig with zero C dependencies.

## Exposed Tokenizer IDs

All 4 presets share a single immutable `bmo.Analyzer` and lock-free workspace pool inside the loaded library:

- `bmo-ko` (`version: 1`): Search default (`mixed` compound decomposition, particles/endings/punctuation filtered, Lucene position gaps preserved)
- `bmo-ko-colloquial` (`version: 1`): Search + colloquial & basic typo recovery (`BMO_TYPO_PRESET_COLLOQUIAL`)
- `bmo-ko-full` (`version: 1`): Search + full colloquial/typo/lengthening recovery (`BMO_TYPO_PRESET_FULL`)
- `bmo-ko-raw` (`version: 1`): Raw morphemes (`decompound: none`, no POS filtering) for `/v1/analyze` inspection

Optional runtime user dictionary: set `BMO_KO_USER_DICT=/path/to/user_dict.tsv` before starting `burnish serve`.

## Build & Test

```bash
cd plugins/bmo-ko
zig build -Doptimize=ReleaseFast
zig build test
```

Output library:
- macOS: `plugins/bmo-ko/zig-out/lib/libburnish_bmo_ko.dylib`
- Linux: `plugins/bmo-ko/zig-out/lib/libburnish_bmo_ko.so`

## Configure in `burnish.yaml`

```yaml
tokenizer_plugins:
  - /abs/path/to/libburnish_bmo_ko.dylib
```

Then create a collection referencing `external_tokenizer`:

```json
{
  "shards": 1,
  "analyzers": [
    {
      "name": "ko_bmo",
      "chain": {
        "tokenizer": "external",
        "external_tokenizer": { "id": "bmo-ko", "version": 1 },
        "filters": ["unicode_simple_lowercase_16"]
      }
    }
  ],
  "fields": [
    { "name": "title", "type": "text", "analyzer": "ko_bmo", "offsets": true, "index_graph": { "mode": "flatten" } },
    { "name": "body",  "type": "text", "analyzer": "ko_bmo", "offsets": true, "index_graph": { "mode": "flatten" } }
  ]
}
```

> Note: `bmo-ko`, `bmo-ko-colloquial`, and `bmo-ko-full` use `BMO_DECOMPOUND_MIXED` (emitting compound + sub-component token graphs with `position_length > 1`), so text fields using them should set `"index_graph": { "mode": "flatten" }`.

