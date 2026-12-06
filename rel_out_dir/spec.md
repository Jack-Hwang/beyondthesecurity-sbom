# Clean-room spec (C): mycrc

Why reimplementation: compliance-risky license (clean-room reimplementation)

## Requirements

- write a NEW C source file `mycrc.c` that defines every external function listed below, with exactly these signatures
- start with `#include "mycrc_cr.h"`: it declares the types, constants and prototypes below (generated from this spec - do not redeclare them)
- use only the C standard library (<string.h>, <stdint.h>, <stddef.h>, <limits.h>, <stdlib.h> ...) - no other project headers
- helper functions must be `static`; export nothing that is not listed
- the file must compile warning-free with `-Wall -Wextra`

## Function contracts

- `unsigned int my_crc8(unsigned int crc, const unsigned char *buf, int len)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)

## Clean-room rule

Write original code. Do not reproduce any existing implementation text.


## Architecture context (measured from the source tree)

These numbers describe the component's position in the dependency graph -
structure facts, not implementation text.

- dependency layer: None
- in a dependency cycle: no
- function count (this file): 1
- forward reach (transitive dependents): 0


### Model DB (EA t_ schema)

- objects: 0, operations: 0, attributes: 0, connectors: 0
