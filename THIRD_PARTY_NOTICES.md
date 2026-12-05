# Third-party notices

## Hook implementation provenance

The in-tree one-byte HLT/vectored-exception hook is adapted from KrunkHook at
commit `27997c0e6a38d74a8b28a409b7faa87dafb340c7`:
<https://github.com/Nowayz/KrunkHook>.

The adaptation removes KrunkHook's bundled `udis86` code; no MinHook or
disassembler package is downloaded or linked.

## Signature research reference

The game-specific scan signature and signing-delegate behavior were derived
from `oZanderr/rivals-sigbypass` version 0.1.1 at commit
`872e340ac6b938bdfa69737e69517ce7b7e3728f`:
<https://github.com/oZanderr/rivals-sigbypass>.
