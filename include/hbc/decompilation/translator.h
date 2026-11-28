/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#ifndef LIBHBC_TRANSLATOR_H
#define LIBHBC_TRANSLATOR_H

#include <hbc/common.h>
#include <hbc/bytecode.h>
#include <hbc/decompilation/literals.h>
#include "token.h"

/* Translate a single parsed instruction into a HbcTokenString */
Result _hbc_translate_instruction_to_tokens(const ParsedInstruction *insn, HbcTokenString *out, LiteralsPrettyPolicy policy, bool suppress_comments);

#endif /* LIBHBC_TRANSLATOR_H */
