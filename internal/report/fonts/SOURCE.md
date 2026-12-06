# Report fonts (DECISIONS D-104)

Embedded unmodified in the binary for PDF reports (SPEC §9.6). SIL Open Font License 1.1 with the
Reserved Font Name "Plex" (`OFL.txt`, the release's `LICENSE.txt`): never modify these files.

| File | Release | SHA-256 |
|---|---|---|
| `IBMPlexSans-Regular.ttf` | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-sans%401.3.6 (`ibm-plex-sans.zip`, `fonts/complete/ttf`), font version 3.006 | `b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6` |
| `IBMPlexSans-SemiBold.ttf` | same release | `c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d` |
| `IBMPlexMono-Regular.ttf` | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0 (`ibm-plex-mono.zip`, `fonts/complete/ttf`), font version 2.005 | `7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43` |

`TestFonts_Pinned` checks the hashes. Plex Sans covers Latin, Latin Extended, Greek and Cyrillic and
symbols such as ≥ and →; Plex Mono the same without Greek. There is no fallback font (G28): any
character a run's font cannot draw is printed as `[U+XXXX]`.
