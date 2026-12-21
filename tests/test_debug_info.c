/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#include "../src/lib/hbc_internal.h"
#include <hbc/opcodes.h>

#include <stdio.h>
#include <string.h>

#define CHECK(x) do { \
	if (!(x)) { \
		fprintf (stderr, "check failed: %s:%d: %s\n", __FILE__, __LINE__, #x); \
		return 1; \
	} \
} while (0)

static int test_small_debug_info(const char *root) {
	char path[512];
	snprintf (path, sizeof (path), "%s/test/bins/hbc/bespoke_eval.hbc", root);

	HBC *hbc = NULL;
	CHECK (hbc_open (path, &hbc).code == RESULT_SUCCESS);
	u32 frame_size = 0;
	CHECK (hbc_get_function_frame_size (hbc, 0, &frame_size).code == RESULT_SUCCESS);
	CHECK (frame_size == hbc->reader.function_headers[0].frameSize);

	HBCDebugInfo di = { 0 };
	CHECK (hbc_get_debug_info (hbc, &di).code == RESULT_SUCCESS);
	CHECK (di.has_debug_info);
	CHECK (di.filename_count == 1);
	CHECK (di.filename_storage_size == 6);
	CHECK (di.file_region_count == 1);
	CHECK (di.functions_with_debug_info == 1);
	CHECK (di.source_locations_size == 13);
	CHECK (di.scope_desc_data_size == 3);
	CHECK (di.textified_data_size == 1);

	HBCSourceLineArray lines = { 0 };
	CHECK (hbc_get_source_lines (hbc, &lines).code == RESULT_SUCCESS);
	CHECK (!hbc->function_flags_ready);
	CHECK (hbc_has_source_lines (hbc));
	CHECK (lines.count == 2);
	CHECK (lines.lines[0].address == 0xb0);
	CHECK (lines.lines[0].function_address == 0);
	CHECK (lines.lines[0].line == 1);
	CHECK (lines.lines[0].column == 1);
	CHECK (!strcmp (lines.lines[0].filename, "yes.js"));
	CHECK (lines.lines[1].address == 0xb4);
	CHECK (lines.lines[1].function_address == 4);
	CHECK (lines.lines[1].line == 1);
	CHECK (lines.lines[1].column == 5);

	hbc_free_source_lines (&lines);
	hbc_close (hbc);
	return 0;
}

static int test_empty_debug_info(const char *root) {
	char path[512];
	snprintf (path, sizeof (path), "%s/test/bins/hbc/index.android.bundle", root);

	HBC *hbc = NULL;
	CHECK (hbc_open (path, &hbc).code == RESULT_SUCCESS);

	HBCDebugInfo di = { 0 };
	CHECK (hbc_get_debug_info (hbc, &di).code == RESULT_SUCCESS);
	CHECK (di.has_debug_info);
	CHECK (di.filename_count == 0);
	CHECK (di.file_region_count == 0);
	CHECK (di.functions_with_debug_info == 0);
	CHECK (di.source_locations_size == 0);
	CHECK (!hbc_has_source_lines (hbc));

	HBCSourceLineArray lines = { 0 };
	CHECK (hbc_get_source_lines (hbc, &lines).code == RESULT_SUCCESS);
	CHECK (lines.count == 0);
	u32 id;
	CHECK (!hbc_get_metro_module (hbc, 0, &id));
	CHECK (!hbc_get_metro_module (hbc, 73, &id));
	CHECK (hbc_get_metro_module (hbc, 74, &id) && id == 0);
	CHECK (hbc_get_metro_module (hbc, 75, &id) && id == 0);
	CHECK (hbc_get_metro_module (hbc, 78, &id) && id == 1);
	CHECK (hbc_get_metro_module (hbc, 5387, &id) && id == 543);
	bool seen[544] = { 0 };
	u32 assigned = 0, distinct = 0;
	for (u32 i = 0; i < hbc_function_count (hbc); i++) {
		if (hbc_get_metro_module (hbc, i, &id)) {
			CHECK (id < R_ARRAY_SIZE (seen));
			assigned++;
			if (!seen[id]) {
				seen[id] = true;
				distinct++;
			}
		}
	}
	printf ("Metro: %u modules, %u owned functions\n", distinct, assigned);
	CHECK (distinct == R_ARRAY_SIZE (seen));
	hbc_close (hbc);
	CHECK (hbc_open (path, &hbc).code == RESULT_SUCCESS);
	CHECK (hbc->reader.header.stringCount > 45 && !strcmp (hbc->reader.strings[45], "__d"));
	char *saved = hbc->reader.strings[45];
	hbc->reader.strings[45] = "__other";
	CHECK (!hbc_get_metro_module (hbc, 74, &id));
	CHECK (!hbc_get_metro_module (hbc, 75, &id));
	hbc->reader.strings[45] = saved;

	hbc_free_source_lines (&lines);
	hbc_close (hbc);
	return 0;
}

static int test_exception_handlers(const char *root) {
	char path[512];
	snprintf (path, sizeof (path), "%s/test/bins/hbc/index.android.bundle", root);

	HBC *hbc = NULL;
	CHECK (hbc_open (path, &hbc).code == RESULT_SUCCESS);
	u32 handler_count = 0;
	u32 generator_count = 0;
	for (u32 function_id = 0; function_id < hbc_function_count (hbc); function_id++) {
		HBCFunc function;
		CHECK (hbc_get_function_info (hbc, function_id, &function).code == RESULT_SUCCESS);
		CHECK (!(function.flags & HBC_FUNCTION_ASYNC));
		if (function.flags & HBC_FUNCTION_GENERATOR) {
			generator_count++;
		}
		HBCExceptionHandlerArray handlers = { 0 };
		CHECK (hbc_get_function_exception_handlers (hbc, function_id, &handlers).code == RESULT_SUCCESS);
		for (u32 i = 0; i < handlers.count; i++) {
			CHECK (handlers.handlers[i].start < handlers.handlers[i].end);
			CHECK (handlers.handlers[i].end <= function.size);
			CHECK (handlers.handlers[i].target < function.size);
		}
		handler_count += handlers.count;
		hbc_free_exception_handlers (&handlers);
	}
	CHECK (handler_count > 0);
	CHECK (generator_count > 0);
	hbc_close (hbc);
	return 0;
}

static const Instruction *find_instruction(HBCISA isa, const char *name) {
	for (u32 i = 0; i < isa.count; i++) {
		if (isa.instructions[i].name && !strcmp (isa.instructions[i].name, name)) {
			return &isa.instructions[i];
		}
	}
	return NULL;
}

static int test_opcode_operand_meanings(void) {
	static const int versions[] = {
		51, 58, 59, 61, 62, 68, 69, 70, 72, 73, 76, 80, 81, 82,
		83, 84, 85, 86, 87, 89, 90, 92, 93, 94, 95, 96, 97, 98, 99
	};
	static const char *function_ops[] = {
		"call_direct", "call_direct_long_index",
		"create_closure", "create_closure_long_index",
		"create_generator_closure", "create_generator_closure_long_index",
		"create_async_closure", "create_async_closure_long_index",
		"create_generator", "create_generator_long_index"
	};
	static const char *builtin_ops[] = {
		"call_builtin", "call_builtin_long", "get_builtin_closure",
		"jmp_builtin_is", "jmp_builtin_is_long",
		"jmp_builtin_is_not", "jmp_builtin_is_not_long"
	};
	HBC hbc = { 0 };
	u8 code[32] = { 0 };
	HBCDecodeCtx ctx = { .hbc = &hbc, .bytes = code, .len = sizeof (code) };
	for (size_t i = 0; i < sizeof (versions) / sizeof (versions[0]); i++) {
		HBCISA isa = hbc_isa_getv (versions[i]);
		ctx.bytecode_version = versions[i];
		for (u32 j = 0; j < isa.count; j++) {
			code[0] = (u8)j;
			HBCInsnInfo info = { 0 };
			CHECK (hbc_dec (&ctx, &info).code == RESULT_SUCCESS);
			CHECK (info.canonical_opcode == hbc_canonical_opcode_from_name (isa.instructions[j].name));
			CHECK (info.size == (isa.instructions[j].name? isa.instructions[j].binary_size: 1));
			free (info.text);
		}
		for (size_t j = 0; j < sizeof (function_ops) / sizeof (function_ops[0]); j++) {
			const Instruction *insn = find_instruction (isa, function_ops[j]);
			if (insn) {
				CHECK (insn->operands[2].operand_meaning == OPERAND_MEANING_FUNCTION_ID);
			}
		}
		for (size_t j = 0; j < sizeof (builtin_ops) / sizeof (builtin_ops[0]); j++) {
			const Instruction *insn = find_instruction (isa, builtin_ops[j]);
			if (insn) {
				CHECK (insn->operands[1].operand_meaning == OPERAND_MEANING_BUILTIN_ID);
			}
		}
	}
	return 0;
}

static int test_function_bytecode_bounds(const char *root) {
	char path[512];
	snprintf (path, sizeof (path), "%s/test/bins/hbc/bespoke_eval.hbc", root);

	HBC *hbc = NULL;
	CHECK (hbc_open (path, &hbc).code == RESULT_SUCCESS);
	CHECK (hbc->reader.function_headers);
	CHECK (r_buf_size (hbc->reader.file_buffer) < UINT32_MAX);

	FunctionHeader *fh = &hbc->reader.function_headers[0];
	fh->offset = (u32)r_buf_size (hbc->reader.file_buffer) + 1;
	fh->bytecodeSizeInBytes = 1;

	const u8 *ptr = (const u8 *)1;
	u32 size = 1;
	CHECK (hbc_get_function_bytecode (hbc, 0, &ptr, &size).code == RESULT_ERROR_INVALID_DATA);
	CHECK (!ptr);
	CHECK (size == 0);

	hbc_close (hbc);
	return 0;
}

static int test_decode_rejects_bad_overflow_string_index(void) {
	StringTableEntry small[1] = { 0 };
	OffsetLengthPair overflow[1] = { 0 };
	small[0].length = 0xff;
	small[0].offset = 1;
	overflow[0].offset = 0x40;
	overflow[0].length = 8;

	HBCStrs tables = {
		.string_count = 1,
		.overflow_string_count = 1,
		.small_string_table = small,
		.overflow_string_table = overflow,
		.string_storage_offset = 0x1000
	};
	const u8 bytes[] = { 115, 0, 0, 0 };
	HBCDecodeCtx ctx = {
		.bytes = bytes,
		.len = sizeof (bytes),
		.bytecode_version = 96,
		.asm_syntax = true,
		.resolve_string_ids = true,
		.string_tables = &tables
	};
	HBCInsnInfo info = { 0 };
	CHECK (hbc_dec (&ctx, &info).code == RESULT_SUCCESS);
	CHECK (info.text);
	CHECK (strstr (info.text, "0x0"));
	CHECK (!strstr (info.text, "0x1040"));
	free (info.text);
	return 0;
}

static int test_literal_addresses(void) {
	u8 keys[] = { 0x71, 1, 0, 0, 0 };
	u8 values[] = { 0x71, 20, 0, 0, 0, 0x71, 36, 0, 0, 0 };
	ShapeTableEntry shape = { .key_buffer_offset = 0, .prop_count = 1 };
	for (u32 version = 96; version <= 97; version++) {
		HBC hbc = { 0 };
		RVecHBCLiteralEntry_init (&hbc.lit_cache.entries);
		hbc.reader.header.version = version;
		hbc.reader.header.arrayBufferSize = sizeof (values);
		hbc.reader.header.objKeyBufferSize = sizeof (keys);
		hbc.reader.header.objValueBufferSize = sizeof (values);
		hbc.reader.arrays = values;
		hbc.reader.arrays_paddr = 0x100;
		hbc.reader.object_keys = keys;
		hbc.reader.object_keys_paddr = 0x200;
		hbc.reader.object_values = values;
		hbc.reader.object_values_paddr = version >= 97? 0x100: 0x300;
		hbc.reader.object_shapes = &shape;
		hbc.reader.object_shape_count = 1;
		u32 num_items = version >= 97? 0: 1;
		CHECK (hbc_literals_register (&hbc, HBC_LIT_OBJECT, num_items, 0, 0, 0x400).code == RESULT_SUCCESS);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_OBJECT, num_items, 0, 5, 0x410).code == RESULT_SUCCESS);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_OBJECT, num_items, 0, 5, 0x420).code == RESULT_SUCCESS);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_ARRAY, 1, 5, 0, 0x430).code == RESULT_SUCCESS);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_OBJECT, num_items, 0, sizeof (values), 0x440).code == RESULT_SUCCESS);
		const HBCLiteralEntry *entries = NULL;
		u32 count = 0;
		CHECK (hbc_literals_list (&hbc, &entries, &count).code == RESULT_SUCCESS);
		CHECK (count == 4);
		CHECK (entries[0].paddr == hbc.reader.object_values_paddr);
		CHECK (entries[1].paddr == hbc.reader.object_values_paddr + 5);
		CHECK (entries[2].paddr == 0x105);
		CHECK (entries[3].paddr == 0);
		CHECK (!strcmp (entries[0].formatted, "{1: 20}"));
		CHECK (!strcmp (entries[1].formatted, "{1: 36}"));
		CHECK (!strcmp (entries[2].formatted, "[36]"));
		CHECK (entries[1].xref_count == 2);
		CHECK (entries[1].xref_addrs[0] == 0x410);
		CHECK (entries[1].xref_addrs[1] == 0x420);
		/* An empty array at offset 5 shares an index key with the second object. */
		CHECK (hbc_literals_register (&hbc, HBC_LIT_ARRAY, 0, 5, 0, 0x450).code == RESULT_SUCCESS);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_ARRAY, 0, 5, 0, 0x460).code == RESULT_SUCCESS);
		CHECK (hbc_literals_list (&hbc, &entries, &count).code == RESULT_SUCCESS);
		CHECK (count == 5 && entries[1].xref_count == 2 && entries[4].xref_count == 2);
		hbc_literals_reset (&hbc);
		CHECK (hbc_literals_register (&hbc, HBC_LIT_ARRAY, 1, 5, 0, 0x430).code == RESULT_SUCCESS);
		CHECK (hbc_literals_count (&hbc) == 1);
		hbc_literals_reset (&hbc);
	}
	return 0;
}

static int test_decompile_switch(void) {
	/* v97 SwitchImm is opcode 143. Case 7 goes to the first return. */
	u8 code[28] = { 143, 0, 24, 0, 0, 0, 20, 0, 0, 0, 7, 0, 0, 0, 7, 0, 0, 0, 104, 0, 104, 0, 0, 0, 18 };
	FunctionHeader fn = { .bytecode = code, .bytecodeSizeInBytes = 22, .frameSize = 1 };
	HBC hbc = { 0 };
	hbc.reader.header.version = 97;
	hbc.reader.header.functionCount = 1;
	hbc.reader.function_headers = &fn;
	hbc.reader.file_buffer = r_buf_new_with_bytes (code, sizeof (code));
	CHECK (hbc.reader.file_buffer);
	char *out = NULL;
	CHECK (hbc_decomp_fn (&hbc, 0, (HBCDecompOptions){ 0 }, &out).code == RESULT_SUCCESS);
	CHECK (strstr (out, "case 7: goto loc_00000012;"));
	free (out);
	r_unref (hbc.reader.file_buffer);
	return 0;
}

static int test_decompile_shared_arrays(void) {
	/* HBC v96: short and long constructors share the same pool offset.
	 * The same offset also supplies shorter prefixes. */
	u8 short_code[] = { 5, 0, 32, 0, 32, 0, 0, 0, 92, 0 };
	u8 long_code[] = { 6, 0, 32, 0, 32, 0, 0, 0, 0, 0, 92, 0 };
	u8 prefix_code[] = { 5, 0, 31, 0, 31, 0, 0, 0, 92, 0 };
	u8 single_code[] = { 5, 0, 30, 0, 30, 0, 0, 0, 92, 0 };
	u8 small_code[] = { 5, 0, 2, 0, 2, 0, 0, 0, 92, 0 };
	FunctionHeader functions[] = {
		{ .offset = 0x100, .frameSize = 1, .bytecode = short_code, .bytecodeSizeInBytes = sizeof (short_code) },
		{ .offset = 0x110, .frameSize = 1, .bytecode = prefix_code, .bytecodeSizeInBytes = sizeof (prefix_code) },
		{ .offset = 0x120, .frameSize = 1, .bytecode = prefix_code, .bytecodeSizeInBytes = sizeof (prefix_code) },
		{ .offset = 0x130, .frameSize = 1, .bytecode = long_code, .bytecodeSizeInBytes = sizeof (long_code) },
		{ .offset = 0x140, .frameSize = 1, .bytecode = single_code, .bytecodeSizeInBytes = sizeof (single_code) },
		{ .offset = 0x150, .frameSize = 1, .bytecode = small_code, .bytecodeSizeInBytes = sizeof (small_code) },
	};
	u8 pool[2 + 32 * sizeof (u32)] = { 0xf0, 32 };
	for (u32 i = 0; i < 32; i++) {
		r_write_le32 (pool + 2 + i * sizeof (u32), 1000000000 + i);
	}
	HBC hbc = {
		.reader = {
			.header = { .version = 96, .functionCount = R_ARRAY_SIZE (functions), .arrayBufferSize = sizeof (pool) },
			.function_headers = functions,
			.arrays = pool,
		},
	};
	HBCDecompOptions opts = { 0 };
	char *out = NULL;
	CHECK (hbc_decomp_all (&hbc, opts, &out).code == RESULT_SUCCESS);
	const char *definition = strstr (out, "const $hbc_array_00000000_32 = () => [1000000000,");
	const char *last_value = strstr (out, "1000000031");
	CHECK (definition && last_value && !strstr (last_value + 1, "1000000031"));
	const char *first_use = strstr (definition, "return $hbc_array_00000000_32();");
	CHECK (first_use && strstr (first_use + 1, "return $hbc_array_00000000_32();"));
	CHECK (strstr (out, "const $hbc_array_00000000_31 = () => [1000000000,"));
	CHECK (strstr (first_use, "return $hbc_array_00000000_31();"));
	CHECK (!strstr (out, "$hbc_array_00000000_30"));
	CHECK (strstr (out, "1000000029];"));
	CHECK (strstr (out, "return [1000000000, 1000000001];"));
	free (out);

	opts.pretty_literals = true;
	opts.suppress_comments = true;
	CHECK (hbc_decomp_all (&hbc, opts, &out).code == RESULT_SUCCESS);
	CHECK (strstr (out, "const $hbc_array_00000000_31 = () => [\n") == out);
	CHECK (strstr (out, "return $hbc_array_00000000_32();"));
	free (out);

	CHECK (hbc_decomp_fn (&hbc, 3, opts, &out).code == RESULT_SUCCESS);
	CHECK (strstr (out, "return [\n  1000000000,"));
	CHECK (strstr (out, "1000000031\n];"));
	free (out);
	return 0;
}

int main(int argc, char **argv) {
	const char *root = argc > 1? argv[1]: ".";
	if (test_small_debug_info (root) || test_empty_debug_info (root) || test_exception_handlers (root) || test_opcode_operand_meanings () || test_function_bytecode_bounds (root) || test_decode_rejects_bad_overflow_string_index () || test_literal_addresses ()) {
		return 1;
	}
	return test_decompile_switch () || test_decompile_shared_arrays ();
}
