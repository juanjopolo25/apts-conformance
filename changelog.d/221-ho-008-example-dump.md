none

Internal change: the HO-008 stand-in writes the OS byte of its gzip header itself, so the example dump under `docs/examples` has the same bytes on every CPython version. CPython 3.13 writes 255 there where 3.11 and 3.12 write 3, and the committed examples no longer matched on 3.13. The examples do not change. See #221.
