# Bundled fonts

The report embeds these fonts and uses no system fonts. They are compiled into
the native module (`src/report/world.rs`). Every file is listed with its
version (from the `name` table of the font) and its SHA-256 checksum. Update
the list when a font changes.

| File | Family | Version | License | SHA-256 |
|------|--------|---------|---------|---------|
| `DejaVuSansMono-Bold.ttf` | DejaVu Sans Mono | 2.37 | Bitstream Vera License | `bce60f1b4421acd9ea51ba6623d7024ecbe6817a953e3654df62a5e6bdf8f769` |
| `DejaVuSansMono.ttf` | DejaVu Sans Mono | 2.37 | Bitstream Vera License | `b4a6c3e4faab8773f4ff761d56451646409f29abedd68f05d38c2df667d3c582` |
| `LibertinusSerif-Bold.otf` | Libertinus Serif | 7.051 | OFL-1.1 | `0264914210ed51b3231ebc92ce529e9f2e166ba9eebf0cd4a579558690a27b64` |
| `LibertinusSerif-BoldItalic.otf` | Libertinus Serif | 7.051 | OFL-1.1 | `47a665259f09f554f5d133d7718cdad43ff462c6a6b2328f38023465e62d57ce` |
| `LibertinusSerif-Italic.otf` | Libertinus Serif | 7.051 | OFL-1.1 | `9a393d63d6e05f620d3dc0190dfd35a8ede58c0808cf0fc9de7fcb9c723e4c24` |
| `LibertinusSerif-Regular.otf` | Libertinus Serif | 7.051 | OFL-1.1 | `fcf06307a77367394fcb0ccb241e59eea70dba3d732be309647611224679c733` |
| `SourceSans3-Bold.otf` | Source Sans 3 | 3.052 | OFL-1.1 | `7776ddb9f3eb58683e59f28d558d8896b768c2d0c80799fb3f1c56c54dfd98c9` |
| `SourceSans3-BoldIt.otf` | Source Sans 3 | 3.052 | OFL-1.1 | `05e97d9adc01059607e97b167a68afb25680db904db7aba831dc2510f14b6515` |
| `SourceSans3-It.otf` | Source Sans 3 | 3.052 | OFL-1.1 | `430b9f0eb1170be0981706d14b6cf87122efba9d86c373bbdf69daf276421462` |
| `SourceSans3-Regular.otf` | Source Sans 3 | 3.052 | OFL-1.1 | `08df266400933d3178d081a45f94a08814c3e55b4b7dd2e0ff69cb1329f13ab6` |

Sources:

- Libertinus Serif: typst-assets 0.15.1, files/fonts/ (Libertinus 7.051, https://github.com/alerque/libertinus).
- DejaVu Sans Mono: typst-assets 0.15.1, files/fonts/ (https://github.com/dejavu-fonts/dejavu-fonts).
- Source Sans 3: https://github.com/adobe-fonts/source-sans/releases/download/3.052R/OTF-source-sans-3.052R.zip (release 3.052R, directory OTF/).

The license texts are in `licenses/` (`libertinus-OFL-1.1.txt`,
`source-sans-OFL-1.1.md`, `dejavu-bitstream-vera.txt`). The fonts are
unmodified.
