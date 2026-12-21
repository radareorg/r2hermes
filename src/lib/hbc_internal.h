/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#ifndef HBC_INTERNAL_H
#define HBC_INTERNAL_H

#include <hbc/hbc.h>
#include <hbc/parser.h>
#include <hbc/literals.h>
#include <r_vec.h>
#include <sdb/ht_uu.h>
#include <stdlib.h>
#include <string.h>

static inline void hbc_literal_entry_fini(HBCLiteralEntry *entry) {
	if (!entry) {
		return;
	}
	free (entry->formatted);
	free (entry->xref_addrs);
}

R_VEC_TYPE_WITH_FINI(RVecHBCLiteralEntry, HBCLiteralEntry, hbc_literal_entry_fini)

typedef struct {
	RVecHBCLiteralEntry entries;
	HtUU *index;
} HBCLiteralCache;

struct HBC {
	HBCReader reader;
	HBCHeader header;
	u32 version;
	u32 string_count;
	const char **strings;
	u32 function_count;
	u32 *function_flags;
	u32 *metro_modules; // module ID plus one, zero if unassigned
	bool function_flags_ready;
	HBCLiteralCache lit_cache;
};

#endif /* HBC_INTERNAL_H */
