/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#include <hbc/hbc.h>
#include <hbc/common.h>
#include <hbc/disasm.h>
#include <hbc/decompilation/decompiler.h>
#include <hbc/decompilation/literals.h>
#include <hbc/literals.h>
#include <hbc/hermes_encoder.h>
#include <hbc/parser.h>
#include <hbc/bytecode.h>
#include "hbc_internal.h"
#include <hbc/opcodes.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

typedef struct {
	u32 source;
	u32 target;
} HBCFunctionEdge;

R_VEC_TYPE(RVecHBCFunctionEdge, HBCFunctionEdge)

/* ============================================================================
 * HBC - Direct File Access API Implementation
 * ============================================================================ */

static Result hbc_parse_reader(HBC *hbc) {
	HBCReader *reader = &hbc->reader;
	RETURN_IF_ERROR (_hbc_reader_read_header (reader));
	RETURN_IF_ERROR (_hbc_reader_read_functions_robust (reader));
	RETURN_IF_ERROR (_hbc_reader_read_string_kinds (reader));
	RETURN_IF_ERROR (_hbc_reader_read_identifier_hashes (reader));
	RETURN_IF_ERROR (_hbc_reader_read_string_tables (reader));
	RETURN_IF_ERROR (_hbc_reader_read_arrays (reader));
	RETURN_IF_ERROR (_hbc_reader_read_bigints (reader));
	RETURN_IF_ERROR (_hbc_reader_read_regexp (reader));
	RETURN_IF_ERROR (_hbc_reader_read_cjs_modules (reader));
	RETURN_IF_ERROR (_hbc_reader_read_function_sources (reader));
	return _hbc_reader_read_debug_info_header (reader);
}

Result hbc_open(const char *path, HBC **out) {
	if (!path || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for hbc_open");
	}

	HBC *hbc = R_NEW0 (HBC);

	Result res = _hbc_reader_init (&hbc->reader);
	if (res.code != RESULT_SUCCESS) {
		free (hbc);
		return res;
	}

	res = _hbc_reader_read_whole_file (&hbc->reader, path);
	if (res.code != RESULT_SUCCESS) {
		_hbc_reader_cleanup (&hbc->reader);
		free (hbc);
		return res;
	}

	*out = hbc;
	return SUCCESS_RESULT ();
}

Result hbc_open_from_memory(const u8 *data, size_t size, HBC **out) {
	if (!data || size == 0 || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for hbc_open_from_memory");
	}

	HBC *hbc = R_NEW0 (HBC);

	Result res = _hbc_reader_init (&hbc->reader);
	if (res.code != RESULT_SUCCESS) {
		free (hbc);
		return res;
	}

	hbc->reader.file_buffer = r_buf_new_with_bytes (data, size);
	if (!hbc->reader.file_buffer) {
		_hbc_reader_cleanup (&hbc->reader);
		free (hbc);
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate buffer");
	}

	res = hbc_parse_reader (hbc);
	if (res.code != RESULT_SUCCESS) {
		hbc_close (hbc);
		return res;
	}

	*out = hbc;
	return SUCCESS_RESULT ();
}

Result hbc_open_from_rbuffer(RBuffer *buf, HBC **out) {
	if (!buf || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for hbc_open_from_rbuffer");
	}
	ut64 size = r_buf_size (buf);
	if (size == 0) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid buffer size");
	}

	HBC *hbc = R_NEW0 (HBC);

	Result res = _hbc_reader_init (&hbc->reader);
	if (res.code != RESULT_SUCCESS) {
		free (hbc);
		return res;
	}

	hbc->reader.file_buffer = r_buf_new_slice (buf, 0, size);
	if (!hbc->reader.file_buffer) {
		_hbc_reader_cleanup (&hbc->reader);
		free (hbc);
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to create buffer view");
	}

	res = hbc_parse_reader (hbc);
	if (res.code != RESULT_SUCCESS) {
		hbc_close (hbc);
		return res;
	}

	*out = hbc;
	return SUCCESS_RESULT ();
}

void hbc_close(HBC *hbc) {
	if (!hbc) {
		return;
	}
	hbc_literals_reset (hbc);
	free (hbc->function_flags);
	free (hbc->metro_modules);
	_hbc_reader_cleanup (&hbc->reader);
	free (hbc);
}

u32 hbc_function_count(HBC *hbc) {
	if (!hbc) {
		return 0;
	}
	return hbc->reader.header.functionCount;
}

u32 hbc_string_count(HBC *hbc) {
	if (!hbc) {
		return 0;
	}
	return hbc->reader.header.stringCount;
}

Result hbc_get_header(HBC *hbc, HBCHeader *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for hbc_get_header");
	}
	*out = hbc->reader.header;
	return SUCCESS_RESULT ();
}

static void add_function_edge(RVecHBCFunctionEdge *edges, u32 source, u32 target) {
	HBCFunctionEdge edge = { .source = source, .target = target };
	RVecHBCFunctionEdge_push_back (edges, &edge);
}

// Match one uninterrupted __d (factory, id, dependencies) registration.
typedef struct {
	u32 step, callee, factory, function, number, id, array;
} MetroCall;

static void metro_instruction(HBC *hbc, MetroCall *call, u8 op, const u32 *v) {
	if (op == OP_TryGetById || op == OP_TryGetByIdLong) {
		const char *name = NULL;
		hbc_get_string (hbc, v[3], &name);
		call->step = name && !strcmp (name, "__d")? 1: 0;
		call->callee = v[0];
		return;
	}
	if (call->step == 1 && (op == OP_CreateClosure || op == OP_CreateClosureLongIndex) &&
		v[0] != call->callee && v[2] < hbc->reader.header.functionCount && v[2] != hbc->reader.header.globalCodeIndex) {
		call->factory = v[0];
		call->function = v[2];
		call->step++;
	} else if (call->step == 2 && (op == OP_LoadConstZero || op == OP_LoadConstUInt8 || op == OP_LoadConstInt) &&
		v[0] != call->callee && v[0] != call->factory) {
		call->number = v[0];
		call->id = op == OP_LoadConstZero? 0: v[1];
		call->step++;
	} else if (call->step == 3 && (op == OP_NewArray || op == OP_NewArrayWithBuffer || op == OP_NewArrayWithBufferLong) &&
		v[0] != call->callee && v[0] != call->factory && v[0] != call->number) {
		call->array = v[0];
		call->step++;
	} else {
		if (call->step == 4 && op == OP_Call4 && v[1] == call->callee && v[3] == call->factory &&
			v[4] == call->number && v[5] == call->array && call->id <= INT32_MAX) {
			if (!hbc->metro_modules) {
				hbc->metro_modules = calloc (hbc->reader.header.functionCount, sizeof (u32));
			}
			if (hbc->metro_modules) {
				u32 *slot = &hbc->metro_modules[call->function];
				*slot = *slot && *slot != call->id + 1? UINT32_MAX: call->id + 1;
			}
		}
		call->step = 0;
	}
}

// Consume each parent link once. Clearing a visited link also stops cycles.
static void inherit_modules(u32 *modules, u32 *parents, u32 count) {
	u32 *path = calloc (count, sizeof (u32));
	if (!path) {
		return;
	}
	for (u32 i = 0; i < count; i++) {
		u32 at = i, depth = 0;
		while (!modules[at] && parents[at] && parents[at] != UINT32_MAX) {
			path[depth++] = at;
			u32 next = parents[at] - 1;
			parents[at] = 0;
			at = next;
		}
		while (depth) {
			modules[path[--depth]] = modules[at];
		}
	}
	free (path);
}

static void hbc_ensure_function_flags(HBC *hbc) {
	if (!hbc || hbc->function_flags_ready) {
		return;
	}
	hbc->function_flags_ready = true;
	const u32 count = hbc->reader.header.functionCount;
	if (!count) {
		return;
	}
	hbc->function_flags = (u32 *)calloc (count, sizeof (u32));
	if (!hbc->function_flags) {
		return;
	}

	u32 *parents = calloc (count, sizeof (u32));
	MetroCall call = { 0 };
	RVecHBCFunctionEdge edges;
	RVecHBCFunctionEdge_init (&edges);
	const HBCISA isa = hbc_isa_getv (hbc->reader.header.version);
	const u8 *opcodes = _hbc_opcode_map (&hbc->reader, isa);
	for (u32 function_id = 0; function_id < count; function_id++) {
		const u8 *code = NULL;
		u32 size = 0;
		if (hbc_get_function_bytecode (hbc, function_id, &code, &size).code != RESULT_SUCCESS || !code) {
			continue;
		}
		for (u32 pc = 0; pc < size;) {
			const u8 opcode = code[pc];
			const Instruction *insn = opcode < isa.count? &isa.instructions[opcode]: NULL;
			if (!insn || !insn->name || !insn->binary_size || insn->binary_size > size - pc) {
				break;
			}
			const u8 op = opcodes[opcode];
			const bool reference = insn->operands[2].operand_meaning == OPERAND_MEANING_FUNCTION_ID;
			const bool registration = function_id == hbc->reader.header.globalCodeIndex &&
				(call.step || op == OP_TryGetById || op == OP_TryGetByIdLong);
			if (!reference && !registration) {
				pc += insn->binary_size;
				continue;
			}
			u32 values[6];
			if (!_hbc_decode_operands (insn, code + pc, size - pc, values, NULL)) {
				break;
			}
			pc += insn->binary_size;
			if (registration) {
				metro_instruction (hbc, &call, op, values);
			}
			if (!reference) {
				continue;
			}
			const u32 target = values[2];
			if (target >= count) {
				continue;
			}
			if (parents && ((op >= OP_CreateClosure && op <= OP_CreateAsyncClosureLongIndex) || op == OP_CreateGenerator || op == OP_CreateGeneratorLongIndex)) {
				u32 *parent = &parents[target];
				*parent = *parent && *parent != function_id + 1? UINT32_MAX: function_id + 1;
			}
			if (op == OP_CreateAsyncClosure || op == OP_CreateAsyncClosureLongIndex) {
				hbc->function_flags[target] |= HBC_FUNCTION_ASYNC;
			} else if (op == OP_CreateGeneratorClosure || op == OP_CreateGeneratorClosureLongIndex) {
				hbc->function_flags[target] |= HBC_FUNCTION_GENERATOR;
				add_function_edge (&edges, function_id, target);
			} else if (op == OP_CreateGenerator || op == OP_CreateGeneratorLongIndex) {
				hbc->function_flags[function_id] |= HBC_FUNCTION_GENERATOR;
				hbc->function_flags[target] |= HBC_FUNCTION_GENERATOR;
				add_function_edge (&edges, function_id, target);
			}
		}
	}

	if (hbc->metro_modules && parents) {
		inherit_modules (hbc->metro_modules, parents, count);
	}
	free (parents);
	bool changed;
	do {
		changed = false;
		HBCFunctionEdge *edge;
		R_VEC_FOREACH (&edges, edge) {
			if ((hbc->function_flags[edge->source] & HBC_FUNCTION_ASYNC) &&
				! (hbc->function_flags[edge->target] & HBC_FUNCTION_ASYNC)) {
				hbc->function_flags[edge->target] |= HBC_FUNCTION_ASYNC;
				changed = true;
			}
		}
	} while (changed);
	for (u32 i = 0; i < count; i++) {
		if (hbc->function_flags[i] & HBC_FUNCTION_ASYNC) {
			hbc->function_flags[i] &= ~HBC_FUNCTION_GENERATOR;
		}
	}
	RVecHBCFunctionEdge_fini (&edges);
}

bool hbc_get_metro_module(HBC *hbc, u32 function_id, u32 *out) {
	if (!hbc || !out || function_id >= hbc_function_count (hbc)) {
		return false;
	}
	hbc_ensure_function_flags (hbc);
	const u32 module = hbc->metro_modules? hbc->metro_modules[function_id]: 0;
	if (!module || module == UINT32_MAX) {
		return false;
	}
	*out = module - 1;
	return true;
}

static const char *function_name(const HBCReader *reader, const FunctionHeader *fh) {
	return reader->strings && fh->functionName < reader->header.stringCount? reader->strings[fh->functionName]: NULL;
}

Result hbc_get_function_info(HBC *hbc, u32 function_id, HBCFunc *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	if (!hbc->reader.function_headers) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "Function table is not loaded");
	}
	if (function_id >= hbc->reader.header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Function ID out of range");
	}
	const FunctionHeader *fh = &hbc->reader.function_headers[function_id];
	out->name = function_name (&hbc->reader, fh);
	out->offset = fh->offset;
	out->size = fh->bytecodeSizeInBytes;
	out->param_count = fh->paramCount;
	hbc_ensure_function_flags (hbc);
	out->flags = hbc->function_flags? hbc->function_flags[function_id]: HBC_FUNCTION_NONE;
	return SUCCESS_RESULT ();
}

Result hbc_get_function_exception_handlers(HBC *hbc, u32 function_id, HBCExceptionHandlerArray *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	out->handlers = NULL;
	out->count = 0;
	HBCReader *reader = &hbc->reader;
	if (!reader->function_headers || function_id >= reader->header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Function ID out of range");
	}
	if (!reader->function_id_to_exc_handlers) {
		return SUCCESS_RESULT ();
	}
	const ExceptionHandlerList *source = &reader->function_id_to_exc_handlers[function_id];
	if (!source->count) {
		return SUCCESS_RESULT ();
	}
	if (!source->handlers) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "Invalid exception handler table");
	}
	HBCExceptionHandler *handlers = (HBCExceptionHandler *)calloc (source->count, sizeof (HBCExceptionHandler));
	if (!handlers) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Cannot allocate exception handlers");
	}
	for (u32 i = 0; i < source->count; i++) {
		handlers[i].start = source->handlers[i].start;
		handlers[i].end = source->handlers[i].end;
		handlers[i].target = source->handlers[i].target;
	}
	out->handlers = handlers;
	out->count = source->count;
	return SUCCESS_RESULT ();
}

void hbc_free_exception_handlers(HBCExceptionHandlerArray *arr) {
	if (arr) {
		R_FREE (arr->handlers);
		arr->count = 0;
	}
}

Result hbc_get_function_offset(HBC *hbc, u32 function_id, u32 *out) {
	if (!hbc || !out || !hbc->reader.function_headers || function_id >= hbc->reader.header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	*out = hbc->reader.function_headers[function_id].offset;
	return SUCCESS_RESULT ();
}

Result hbc_get_function_frame_size(HBC *hbc, u32 function_id, u32 *out) {
	if (!hbc || !out || !hbc->reader.function_headers || function_id >= hbc->reader.header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	*out = hbc->reader.function_headers[function_id].frameSize;
	return SUCCESS_RESULT ();
}

Result hbc_get_string(HBC *hbc, u32 index, const char **out_str) {
	if (!hbc || !out_str) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	if (index >= hbc->reader.header.stringCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "String ID out of range");
	}
	*out_str = hbc->reader.strings[index];
	return SUCCESS_RESULT ();
}

Result hbc_get_string_meta(HBC *hbc, u32 index, HBCStringMeta *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	HBCReader *r = &hbc->reader;
	if (index >= r->header.stringCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "String ID out of range");
	}

	u32 is_utf16 = r->small_string_table[index].isUTF16;
	u32 length = r->small_string_table[index].length;
	u32 off = r->small_string_table[index].offset;

	if (length == 0xFF) {
		u32 oi = off;
		/* Bounds check: ensure oi is within overflow_string_table bounds */
		if (oi >= r->header.overflowStringCount) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Overflow string index out of bounds");
		}
		/* Additional safety check: ensure overflow_string_table exists */
		if (!r->overflow_string_table) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Overflow string table not allocated");
		}
		off = r->overflow_string_table[oi].offset;
		length = r->overflow_string_table[oi].length;
	}

	out->isUTF16 = is_utf16 != 0;
	out->offset = r->string_storage_file_offset + off;
	out->length = length;
	out->kind = (HBCStringKind)r->string_kinds[index];
	return SUCCESS_RESULT ();
}

Result hbc_get_string_tables(HBC *hbc, HBCStrs *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	out->string_count = hbc->reader.header.stringCount;
	out->overflow_string_count = hbc->reader.header.overflowStringCount;
	out->small_string_table = hbc->reader.small_string_table;
	out->overflow_string_table = hbc->reader.overflow_string_table;
	out->string_storage_offset = hbc->reader.string_storage_file_offset;
	return SUCCESS_RESULT ();
}

Result hbc_get_function_source(HBC *hbc, u32 function_id, const char **out_src) {
	if (!hbc || !out_src) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	if (function_id >= hbc->reader.header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Function ID out of range");
	}
	*out_src = NULL;
	if (hbc->reader.function_sources) {
		for (u32 i = 0; i < hbc->reader.header.functionSourceCount; i++) {
			if (hbc->reader.function_sources[i].function_id != function_id) {
				continue;
			}
			u32 string_id = hbc->reader.function_sources[i].string_id;
			if (string_id < hbc->reader.header.stringCount) {
				*out_src = hbc->reader.strings[string_id];
			}
			break;
		}
	}
	return SUCCESS_RESULT ();
}

static bool read_sleb128(const u8 *data, size_t size, size_t *pos, int64_t *out) {
	uint64_t result = 0;
	unsigned shift = 0;
	u8 byte = 0;

	do {
		if (*pos >= size || shift > 63) {
			return false;
		}
		byte = data[(*pos)++];
		if (shift == 63 && (byte & 0x7e)) {
			return false;
		}
		result |= ((uint64_t) (byte & 0x7f)) << shift;
		shift += 7;
	} while (byte & 0x80);

	if ((shift < 64) && (byte & 0x40)) {
		result |= (~0ULL) << shift;
	}
	*out = (int64_t)result;
	return true;
}

static const char *debug_filename_at(HBCReader *reader, u32 index) {
	const u32 count = reader->debug_info_header.filename_count;
	if (index >= count || !reader->debug_string_table || !reader->debug_string_storage) {
		return NULL;
	}
	if (!reader->debug_filenames) {
		reader->debug_filenames = (char **)calloc (count, sizeof (char *));
		if (!reader->debug_filenames) {
			return NULL;
		}
	}
	if (!reader->debug_filenames[index]) {
		const OffsetLengthPair *entry = &reader->debug_string_table[index];
		const size_t storage_size = reader->debug_string_storage_size;
		if ((size_t)entry->offset > storage_size || (size_t)entry->length > storage_size - entry->offset) {
			return NULL;
		}
		char *filename = (char *)malloc ((size_t)entry->length + 1);
		if (!filename) {
			return NULL;
		}
		memcpy (filename, reader->debug_string_storage + entry->offset, entry->length);
		filename[entry->length] = '\0';
		reader->debug_filenames[index] = filename;
	}
	return reader->debug_filenames[index];
}

// Source records and file regions are both ordered by byte offset.
static const char *debug_filename_for_source_offset(HBCReader *reader, size_t offset, size_t *next) {
	while (*next < reader->debug_file_region_count && reader->debug_file_regions[*next].from_address <= offset) {
		(*next)++;
	}
	return *next? debug_filename_at (reader, reader->debug_file_regions[*next - 1].filename_id): NULL;
}

static Result append_source_line(HBCSourceLineArray *arr, u32 *cap, const HBCSourceLine *line) {
	if (arr->count >= *cap) {
		u32 next = *cap? (*cap * 2): 64;
		HBCSourceLine *lines = (HBCSourceLine *)realloc (arr->lines, (size_t)next * sizeof (HBCSourceLine));
		if (!lines) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate source lines");
		}
		arr->lines = lines;
		*cap = next;
	}
	arr->lines[arr->count++] = *line;
	return SUCCESS_RESULT ();
}

#define PARSE_FAIL(msg) \
	do { \
		res = ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, msg); \
		goto fail; \
	} while (0)

Result hbc_get_source_lines(HBC *hbc, HBCSourceLineArray *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	memset (out, 0, sizeof (*out));
	HBCReader *reader = &hbc->reader;
	RETURN_IF_ERROR (_hbc_reader_read_debug_info (reader));
	const u8 *data = reader->sources_data_storage;
	const size_t size = reader->sources_data_storage_size;
	if (!data || !size) {
		return SUCCESS_RESULT ();
	}

	Result res = SUCCESS_RESULT ();
	u32 cap = 0;
	const bool compact = reader->header.version >= 98;
	size_t next_region = 0;
	size_t pos = 0;
	while (pos < size) {
		const size_t source_offset = pos;
		int64_t function_id = 0, line = 0, column = 0;
		if (source_offset > UINT32_MAX || !read_sleb128 (data, size, &pos, &function_id) || !read_sleb128 (data, size, &pos, &line) || !read_sleb128 (data, size, &pos, &column)) {
			PARSE_FAIL ("Invalid source location header");
		}
		if (function_id < 0 || function_id >= (int64_t)reader->header.functionCount || line < 0 || line > UINT32_MAX || column < 0 || column > UINT32_MAX) {
			PARSE_FAIL ("Source location header out of range");
		}

		int64_t env = 0;
		if (compact && !read_sleb128 (data, size, &pos, &env)) {
			PARSE_FAIL ("Invalid source environment");
		}
		u32 offset;
		if (hbc_get_function_offset (hbc, (u32)function_id, &offset).code != RESULT_SUCCESS) {
			PARSE_FAIL ("Missing function header");
		}
		HBCSourceLine sl = {
			.function_id = (u32)function_id,
			.address = offset,
			.line = (u32)line,
			.column = (u32)column,
			.filename = debug_filename_for_source_offset (reader, source_offset, &next_region)
		};
		res = append_source_line (out, &cap, &sl);
		if (res.code != RESULT_SUCCESS) {
			goto fail;
		}

		int64_t address = 0, statement = 0;
		for (;;) {
			const size_t location_offset = pos;
			int64_t adelta = 0;
			if (!read_sleb128 (data, size, &pos, &adelta)) {
				PARSE_FAIL ("Invalid source location address delta");
			}
			if (adelta == -1) {
				break;
			}
			int64_t ldelta = 0, cdelta = 0, scope = 0, sdelta = 0;
			if (adelta < 0 || adelta > UINT32_MAX - address || !read_sleb128 (data, size, &pos, &ldelta)) {
				PARSE_FAIL ("Invalid source location entry");
			}
			address += adelta;
			if (compact && !ldelta) {
				continue;
			}
			if ((compact && ! (ldelta & 1)) || !read_sleb128 (data, size, &pos, &cdelta)) {
				PARSE_FAIL ("Invalid source location column");
			}
			if (!compact && (!read_sleb128 (data, size, &pos, &scope) || !read_sleb128 (data, size, &pos, &env))) {
				PARSE_FAIL ("Invalid source scope");
			}
			if ((ldelta & (compact? 2: 1)) && !read_sleb128 (data, size, &pos, &sdelta)) {
				PARSE_FAIL ("Invalid source location statement delta");
			}
			if (compact && (ldelta & 4) && !read_sleb128 (data, size, &pos, &env)) {
				PARSE_FAIL ("Invalid source environment delta");
			}
			ldelta = compact? (ldelta - (ldelta & 7)) / 8: (ldelta - (ldelta & 1)) / 2;
			if (cdelta > UINT32_MAX - column || sdelta > UINT32_MAX - statement) {
				PARSE_FAIL ("Source location delta out of range");
			}
			sl.filename = debug_filename_for_source_offset (reader, location_offset, &next_region);
			line += ldelta;
			column += cdelta;
			statement += sdelta;
			if (address < 0 || address > UINT32_MAX || (uint64_t)offset + (uint64_t)address > UINT32_MAX || line < 0 || line > UINT32_MAX || column < 0 || column > UINT32_MAX || statement < 0 || statement > UINT32_MAX) {
				PARSE_FAIL ("Source location entry out of range");
			}
			sl.address = offset + (u32)address;
			sl.function_address = (u32)address;
			sl.line = (u32)line;
			sl.column = (u32)column;
			sl.statement = (u32)statement;
			res = append_source_line (out, &cap, &sl);
			if (res.code != RESULT_SUCCESS) {
				goto fail;
			}
		}
	}
	return SUCCESS_RESULT ();
fail:
	hbc_free_source_lines (out);
	return res;
}

#undef PARSE_FAIL

void hbc_free_source_lines(HBCSourceLineArray *arr) {
	if (!arr) {
		return;
	}
	free (arr->lines);
	memset (arr, 0, sizeof (*arr));
}

/* Describes the file, not the runtime preference: true iff the file carries
 * a non-empty source-locations blob. Relies on the DebugInfoHeader parsed at
 * load time, so callers pay no body-parse cost for this query. */
bool hbc_has_source_lines(HBC *hbc) {
	if (!hbc || hbc->reader.header.debugInfoOffset == 0) {
		return false;
	}
	if (_hbc_reader_read_debug_info_header (&hbc->reader).code != RESULT_SUCCESS) {
		return false;
	}
	return hbc->reader.debug_info_header.scope_desc_data_offset > 0;
}

Result hbc_get_debug_info(HBC *hbc, HBCDebugInfo *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	memset (out, 0, sizeof (*out));
	HBCReader *reader = &hbc->reader;
	out->has_debug_info = reader->header.debugInfoOffset != 0;
	if (!out->has_debug_info) {
		return SUCCESS_RESULT ();
	}
	RETURN_IF_ERROR (_hbc_reader_read_debug_info (reader));
	out->filename_count = reader->debug_info_header.filename_count;
	out->filename_storage_size = reader->debug_info_header.filename_storage_size;
	out->file_region_count = reader->debug_info_header.file_region_count;
	out->source_locations_size = (u32)reader->sources_data_storage_size;
	out->scope_desc_data_size = (u32)reader->scope_desc_data_storage_size;
	out->textified_data_size = (u32)reader->textified_data_storage_size;
	out->string_table_size = (u32)reader->string_table_storage_size;
	out->debug_data_size = reader->debug_info_header.debug_data_size;
	if (reader->function_headers) {
		for (u32 i = 0; i < reader->header.functionCount; i++) {
			if (reader->function_headers[i].hasDebugInfo) {
				out->functions_with_debug_info++;
			}
		}
	}
	return SUCCESS_RESULT ();
}

Result hbc_get_function_bytecode(HBC *hbc, u32 function_id, const u8 **out_ptr, u32 *out_size) {
	if (!hbc || !out_ptr || !out_size) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	*out_ptr = NULL;
	*out_size = 0;
	if (!hbc->reader.file_buffer || !hbc->reader.function_headers) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "Bytecode data is not loaded");
	}
	if (function_id >= hbc->reader.header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Function ID out of range");
	}
	const FunctionHeader *fh = &hbc->reader.function_headers[function_id];
	/* Recover the canonical size for deduplicated functions, which encode
	 * bytecodeSizeInBytes == 0 while pointing at a shared body. */
	u32 size = fh->bytecodeSizeInBytes;
	if (size == 0) {
		size = _hbc_reader_resolve_deduped_size (&hbc->reader, fh);
	}
	ut64 file_size = r_buf_size (hbc->reader.file_buffer);
	if (fh->offset > file_size || size > file_size - fh->offset) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "Function bytecode range is out of bounds");
	}
	const u8 *file_bytes = NULL;
	if (hbc->reader.file_buffer->type == R_BUFFER_BYTES && hbc->reader.file_buffer->rb_bytes && hbc->reader.file_buffer->rb_bytes->buf) {
		file_bytes = hbc->reader.file_buffer->rb_bytes->buf;
	} else {
		if (file_size > SIZE_MAX) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "File is too large");
		}
		if (!hbc->reader.file_bytes_cache) {
			hbc->reader.file_bytes_cache = (u8 *)malloc ((size_t)file_size);
			if (!hbc->reader.file_bytes_cache) {
				return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate file cache");
			}
			if ((ut64)r_buf_read_at (hbc->reader.file_buffer, 0, hbc->reader.file_bytes_cache, file_size) != file_size) {
				R_FREE (hbc->reader.file_bytes_cache);
				return ERROR_RESULT (RESULT_ERROR_READ, "Failed to cache file buffer");
			}
		}
		file_bytes = hbc->reader.file_bytes_cache;
	}
	*out_ptr = file_bytes + fh->offset;
	*out_size = size;
	return SUCCESS_RESULT ();
}

/* ============================================================================
 * HBC Decompilation API (Primary Public Interface)
 * ============================================================================ */

Result hbc_decomp_fn(
	HBC *hbc,
	u32 function_id,
	HBCDecompOptions options,
	char **out_str) {
	if (!hbc || !out_str) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	RStrBuf sb;
	r_strbuf_init (&sb);
	Result res = _hbc_decompile_function_with_state (hbc, function_id, options, &sb);
	if (res.code != RESULT_SUCCESS) {
		r_strbuf_fini (&sb);
		return res;
	}

	*out_str = r_strbuf_drain_nofree (&sb);
	if (!*out_str) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to drain decompilation output");
	}
	return SUCCESS_RESULT ();
}

Result hbc_decomp_all(
	HBC *hbc,
	HBCDecompOptions options,
	char **out_str) {
	if (!hbc || !out_str) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	RStrBuf sb;
	r_strbuf_init (&sb);
	Result res = _hbc_decompile_all_with_state (hbc, options, &sb);
	if (res.code != RESULT_SUCCESS) {
		r_strbuf_fini (&sb);
		return res;
	}

	*out_str = r_strbuf_drain_nofree (&sb);
	if (!*out_str) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to drain decompilation output");
	}
	return SUCCESS_RESULT ();
}

Result hbc_all_funcs(
	HBC *hbc,
	HBCFuncArray *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	u32 count = hbc_function_count (hbc);
	if (count == 0) {
		out->functions = NULL;
		out->count = 0;
		return SUCCESS_RESULT ();
	}

	out->functions = (HBCFunc *)malloc (count * sizeof (HBCFunc));
	if (!out->functions) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate function array");
	}

	for (u32 i = 0; i < count; i++) {
		Result res = hbc_get_function_info (hbc, i, &out->functions[i]);
		if (res.code != RESULT_SUCCESS) {
			free (out->functions);
			out->functions = NULL;
			out->count = 0;
			return res;
		}
	}

	out->count = count;
	return SUCCESS_RESULT ();
}

void hbc_free_funcs(HBCFuncArray *arr) {
	if (arr) {
		free (arr->functions);
		arr->functions = NULL;
		arr->count = 0;
	}
}

static Result hbc_eval_sites_add(HBCEvalSites *out, u32 *cap, const HBCEvalSite *site) {
	if (out->count >= *cap) {
		u32 new_cap = *cap? *cap * 2: 8;
		HBCEvalSite *new_sites = (HBCEvalSite *)realloc (out->sites, (size_t)new_cap * sizeof (*new_sites));
		if (!new_sites) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate eval sites");
		}
		out->sites = new_sites;
		*cap = new_cap;
	}
	out->sites[out->count++] = *site;
	return SUCCESS_RESULT ();
}

Result hbc_find_eval_sites(HBC *hbc, HBCEvalSites *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}
	memset (out, 0, sizeof (*out));
	HBCReader *reader = &hbc->reader;
	HBCISA isa = hbc_isa_getv (reader->header.version);
	if (!isa.instructions) {
		return ERROR_RESULT (RESULT_ERROR_UNSUPPORTED_VERSION, "No ISA for Hermes bytecode version");
	}
	const u8 *opcodes = _hbc_opcode_map (reader, isa);
	u32 cap = 0;
	for (u32 fid = 0; fid < reader->header.functionCount; fid++) {
		const u8 *code = NULL;
		u32 size = 0;
		if (hbc_get_function_bytecode (hbc, fid, &code, &size).code != RESULT_SUCCESS || !code) {
			continue;
		}
		for (u32 pc = 0; pc < size;) {
			const u8 op = code[pc];
			const Instruction *inst = (op < isa.count)? &isa.instructions[op]: NULL;
			if (!inst || !inst->name || !inst->binary_size || inst->binary_size > size - pc) {
				break;
			}
			if (opcodes[op] == OP_DirectEval) {
				const FunctionHeader *fh = &reader->function_headers[fid];
				HBCEvalSite site = {
					.function_id = fid,
					.address = fh->offset + pc,
					.offset = pc,
					.function_address = fh->offset,
					.function_name = function_name (reader, fh),
					.strict = inst->operands[2].operand_type != OPERAND_TYPE_NONE && code[pc + 3] != 0,
};
				Result res = hbc_eval_sites_add (out, &cap, &site);
				if (res.code != RESULT_SUCCESS) {
					hbc_free_eval_sites (out);
					return res;
				}
			}
			pc += inst->binary_size;
		}
	}
	return SUCCESS_RESULT ();
}

void hbc_free_eval_sites(HBCEvalSites *sites) {
	if (!sites) {
		return;
	}
	free (sites->sites);
	sites->sites = NULL;
	sites->count = 0;
}

/* Single-instruction decode functions */

static char *build_literal_comment(HBCReader *reader, const char *mnemonic, const u32 *ovs, const char *base_text) {
	const bool is_obj = mnemonic && !strncmp (mnemonic, "new_object_with_buffer", strlen ("new_object_with_buffer"));
	RStrBuf sb;
	r_strbuf_init (&sb);
	Result fmt_res;
	if (is_obj) {
		const u32 key_count = ovs[1];
		const u32 value_count = ovs[2];
		const u32 keys_id = ovs[3];
		const u32 values_id = ovs[4];
		fmt_res = _hbc_format_object_literal (reader, key_count, value_count, keys_id, values_id, &sb, LITERALS_PRETTY_NEVER, true);
	} else {
		const u32 value_count = ovs[2];
		const u32 array_id = ovs[3];
		fmt_res = _hbc_format_array_literal (reader, value_count, array_id, &sb, LITERALS_PRETTY_NEVER, true);
	}
	char *result = NULL;
	int sb_len = r_strbuf_length (&sb);
	const char *sb_text = r_strbuf_get (&sb);
	if (fmt_res.code == RESULT_SUCCESS && sb_text && sb_len > 0) {
		size_t base_len = strlen (base_text);
		result = (char *)malloc (base_len + 4 + (size_t)sb_len + 1);
		if (result) {
			memcpy (result, base_text, base_len);
			memcpy (result + base_len, "  ; ", 4);
			memcpy (result + base_len + 4, sb_text, (size_t)sb_len + 1);
		}
	}
	r_strbuf_fini (&sb);
	return result;
}

Result hbc_dec(const HBCDecodeCtx *ctx, HBCInsnInfo *out) {
	if (!ctx || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid context");
	}

	u32 bytecode_version = ctx->bytecode_version;
	if (bytecode_version == 0) {
		bytecode_version = 96;
		hbc_debug_printf ("Warning: bytecode version not specified, defaulting to %u\n", bytecode_version);
	}

	if (!ctx->bytes || !out || ctx->len == 0) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	/* Get the ISA for this bytecode version */
	HBCISA isa = hbc_isa_getv (bytecode_version);
	if (!isa.instructions || isa.count == 0) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid bytecode version");
	}

	/* Read opcode */
	u8 opcode = ctx->bytes[0];

	/* Get instruction definition */
	const Instruction *inst = (opcode < isa.count)? &isa.instructions[opcode]: NULL;
	if (!inst || !inst->name) {
		out->text = strdup ("unk");
		out->size = 1;
		out->opcode = opcode;
		out->canonical_opcode = HBC_CANONICAL_OPCODE_UNKNOWN;
		out->mnemonic = NULL;
		out->is_jump = false;
		out->is_call = false;
		out->jump_target = 0;
		return SUCCESS_RESULT ();
	}

	/* Parse operands */
	u32 operand_values[6];
	size_t pos = _hbc_decode_operands (inst, ctx->bytes, ctx->len, operand_values, NULL);

	/* Format output string */
	char buf[512];
	const char *mnemonic = inst->name;
	int offset = snprintf (buf, sizeof (buf), "%s", mnemonic);

	if (ctx->asm_syntax) {
		/* ASM syntax: mnemonic operand1, operand2, ... */
		for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
			if (i) {
				buf[offset++] = ',';
			}
			buf[offset++] = ' ';

			OperandType operand_type = inst->operands[i].operand_type;
			OperandMeaning operand_meaning = inst->operands[i].operand_meaning;
			u32 val = operand_values[i];

			if (operand_type == OPERAND_TYPE_REG8 || operand_type == OPERAND_TYPE_REG32) {
				offset += snprintf (buf + offset, sizeof (buf) - offset, "r%u", val);
			} else if (operand_meaning == OPERAND_MEANING_STRING_ID) {
				/* For string IDs, output the string storage offset (not the ID)
				 * so r2 can replace it with flags */
				if (ctx->resolve_string_ids && (ctx->hbc || (ctx->string_tables && ctx->string_tables->string_storage_offset != 0))) {
					u64 file_offset = 0;
					bool found = false;

					if (ctx->hbc) {
						HBCStringMeta meta;
						if (hbc_get_string_meta (ctx->hbc, val, &meta).code == RESULT_SUCCESS) {
							file_offset = meta.offset;
							found = true;
						}
					} else if (ctx->string_tables) {
						/* Cast to proper types for access */
						const StringTableEntry *small_table = (const StringTableEntry *)ctx->string_tables->small_string_table;
						const OffsetLengthPair *overflow_table = (const OffsetLengthPair *)ctx->string_tables->overflow_string_table;

						/* Look up string storage offset from string tables */
						if (val < ctx->string_tables->string_count && small_table) {
							u32 str_offset = 0;
							if (small_table[val].length == 0xFF) {
								/* Overflow string */
								u32 overflow_idx = small_table[val].offset;
								if (overflow_table && overflow_idx < ctx->string_tables->overflow_string_count) {
									str_offset = overflow_table[overflow_idx].offset;
									found = true;
								}
							} else {
								str_offset = small_table[val].offset;
								found = true;
							}
							file_offset = ctx->string_tables->string_storage_offset + str_offset;
						}
					}

					if (found) {
						/* Output the file-absolute string offset in hex - r2 will replace this with the string flag */
						offset += snprintf (buf + offset, sizeof (buf) - offset, "0x%llx", (unsigned long long)file_offset);
					} else {
						/* Fallback: just show the ID */
						offset += snprintf (buf + offset, sizeof (buf) - offset, "0x%x", val);
					}
				} else {
					/* No string tables available, just show the ID */
					offset += snprintf (buf + offset, sizeof (buf) - offset, "0x%x", val);
				}
			} else {
				offset += snprintf (buf + offset, sizeof (buf) - offset, "%u", val);
			}
		}
	} else {
		/* Default syntax */
		for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
			offset += snprintf (buf + offset, sizeof (buf) - offset, " %u", operand_values[i]);
		}
	}

	if ((ctx->build_objects || hbc_get_inline_literals ()) && ctx->hbc) {
		const bool is_literal_op = !strncmp (mnemonic, "new_object_with_buffer", strlen ("new_object_with_buffer")) ||
			!strncmp (mnemonic, "new_array_with_buffer", strlen ("new_array_with_buffer"));
		if (is_literal_op) {
			char *with_comment = build_literal_comment (&ctx->hbc->reader, mnemonic, operand_values, buf);
			out->text = with_comment? with_comment: strdup (buf);
		} else {
			out->text = strdup (buf);
		}
	} else {
		out->text = strdup (buf);
	}
	out->size = (u32)pos;
	out->opcode = opcode;
	out->canonical_opcode = ctx->hbc? _hbc_opcode_map (&ctx->hbc->reader, isa)[opcode]: hbc_canonical_opcode_from_name (mnemonic);
	out->mnemonic = inst->name;

	/* Detect jumps and calls (using snake_case mnemonic) */
	out->is_jump = (strncmp (mnemonic, "jmp", 3) == 0) || (strncmp (mnemonic, "j", 1) == 0 && mnemonic[1] >= 'a' && mnemonic[1] <= 'z');
	out->is_call = (strncmp (mnemonic, "call", 4) == 0) || (strcmp (mnemonic, "construct") == 0);
	out->jump_target = 0;

	if (!out->is_jump && !strncmp (mnemonic, "save_generator", strlen ("save_generator"))) {
		out->is_jump = true;
	}
	if (out->is_jump && operand_values[0] != 0) {
		/* Calculate jump target (relative offset) */
		out->jump_target = ctx->pc + (i32)operand_values[0];
	}

	return SUCCESS_RESULT ();
}

typedef struct {
	const char *name; /* exact match, else match prefix */
	const char *prefix;
	const char *kind;
	const char *module; /* NULL for exports */
	HBCBindingType type;
} BindingHint;

static const BindingHint g_hints[] = {
	{ "NativeModules", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "TurboModuleRegistry", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "__turboModuleProxy", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "requireNativeComponent", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "codegenNativeComponent", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "NativeEventEmitter", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "RCTDeviceEventEmitter", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "HermesInternal", NULL, "native", "react-native", HBC_BINDING_IMPORT },
	{ "require", NULL, "js", "react-native", HBC_BINDING_IMPORT },
	{ "metroRequire", NULL, "js", "react-native", HBC_BINDING_IMPORT },
	{ "__r", NULL, "js", "react-native", HBC_BINDING_IMPORT },
	{ "importScripts", NULL, "js", "react-native", HBC_BINDING_IMPORT },
	{ "global", NULL, "global", "react-native", HBC_BINDING_IMPORT },
	{ "globalThis", NULL, "global", "react-native", HBC_BINDING_IMPORT },
	{ "exports", NULL, "module", NULL, HBC_BINDING_EXPORT },
	{ "module", NULL, "module", NULL, HBC_BINDING_EXPORT },
	{ "__esModule", NULL, "module", NULL, HBC_BINDING_EXPORT },
	{ "default", NULL, "module", NULL, HBC_BINDING_EXPORT },
	{ NULL, "RCT", "native", "react-native", HBC_BINDING_IMPORT },
	{ NULL, "Native", "native", "react-native", HBC_BINDING_IMPORT },
};
#define HINTS_N (sizeof (g_hints) / sizeof (g_hints[0]))

/* Per-sid dedup flags for hbc_scan_bindings; avoids O (N^2) strcmp dedup. */
#define SEEN_CJS 0x1
#define SEEN_IMP 0x2
#define SEEN_EXP 0x4

static bool is_export_marker(const char *s) {
	return !strcmp (s, "exports") || !strcmp (s, "module");
}

static bool is_export_store(const char *name) {
	return strstr (name, "put") && strstr (name, "by_id");
}

static Result binding_add(HBCBindings *out, HBCBindingType type, const char *kind, const char *name, const char *module, u32 function_id, u32 offset, u32 string_id) {
	HBCBinding *nb = realloc (out->bindings, (out->count + 1) * sizeof (HBCBinding));
	if (!nb) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "OOM");
	}
	out->bindings = nb;
	HBCBinding *b = &nb[out->count++];
	*b = (HBCBinding){
		.type = type,
		.kind = kind,
		.name = strdup (name),
		.module = module? strdup (module): NULL,
		.function_id = function_id,
		.offset = offset,
		.string_id = string_id,
};
	if (!b->name || (module && !b->module)) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "OOM");
	}
	return SUCCESS_RESULT ();
}

size_t _hbc_decode_operands(const Instruction *inst, const u8 *bytes, size_t len, u32 values[6], double *number) {
	size_t pos = 1;
	memset (values, 0, 6 * sizeof (u32));
	for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
		OperandType t = inst->operands[i].operand_type;
		size_t need;
		switch (t) {
		case OPERAND_TYPE_REG8:
		case OPERAND_TYPE_UINT8:
			need = 1;
			if (pos + need > len) {
				return 0;
			}
			values[i] = bytes[pos];
			break;
		case OPERAND_TYPE_ADDR8:
			need = 1;
			if (pos + need > len) {
				return 0;
			}
			values[i] = (u32) (i32) (i8)bytes[pos];
			break;
		case OPERAND_TYPE_UINT16:
			need = 2;
			if (pos + need > len) {
				return 0;
			}
			values[i] = r_read_le16 (bytes + pos);
			break;
		case OPERAND_TYPE_REG32:
		case OPERAND_TYPE_UINT32:
		case OPERAND_TYPE_IMM32:
		case OPERAND_TYPE_ADDR32:
			need = 4;
			if (pos + need > len) {
				return 0;
			}
			values[i] = r_read_le32 (bytes + pos);
			break;
		case OPERAND_TYPE_DOUBLE:
			need = 8;
			if (pos + need > len) {
				return 0;
			}
			if (number) {
				u64 raw = r_read_le64 (bytes + pos);
				memcpy (number, &raw, sizeof (raw));
			}
			break;
		default:
			return 0;
		}
		pos += need;
	}
	return pos;
}

static Result scan_hint_matches(HBCBindings *out, const char *s, u32 fid, u32 off, u32 sid, u8 *flag) {
	/* Dedup identical (kind,module) across hints (pointers are stable literals).
	 * Set SEEN_EXP when adding an EXPORT so caller's put_by_id skips this sid. */
	const void *added[HINTS_N * 2];
	u32 added_n = 0;
	for (size_t h = 0; h < HINTS_N; h++) {
		const BindingHint *hint = &g_hints[h];
		bool match = hint->name? !strcmp (s, hint->name): !strncmp (s, hint->prefix, strlen (hint->prefix));
		if (!match) {
			continue;
		}
		bool dup = false;
		for (u32 a = 0; a < added_n; a += 2) {
			if (added[a] == hint->kind && added[a + 1] == hint->module) {
				dup = true;
				break;
			}
		}
		if (dup) {
			continue;
		}
		added[added_n++] = hint->kind;
		added[added_n++] = hint->module;
		if (hint->type == HBC_BINDING_EXPORT) {
			*flag |= SEEN_EXP;
		}
		RETURN_IF_ERROR (binding_add (out, hint->type, hint->kind, s, hint->module, fid, off, sid));
	}
	return SUCCESS_RESULT ();
}

Result hbc_scan_bindings(HBC *hbc, HBCBindings *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "invalid args");
	}
	memset (out, 0, sizeof (*out));
	HBCReader *r = &hbc->reader;
	HBCISA isa = hbc_isa_getv (r->header.version);
	if (!isa.instructions) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "no isa for version");
	}
	u32 sc = r->header.stringCount;
	u8 *seen = sc? calloc (sc, 1): NULL;
	if (sc && !seen) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "OOM");
	}
	Result res = SUCCESS_RESULT ();
	if (r->header.cjsModuleCount > 0 && r->header.version >= 77 && r->cjs_modules) {
		for (u32 i = 0; i < r->header.cjsModuleCount; i++) {
			u32 sid = r->cjs_modules[i].symbol_id;
			const char *name = (sid < sc && r->strings)? r->strings[sid]: NULL;
			if (!name || !*name || (seen[sid] & SEEN_CJS)) {
				continue;
			}
			seen[sid] |= SEEN_CJS;
			res = binding_add (out, HBC_BINDING_IMPORT, "cjs", name, "commonjs", 0, r->cjs_modules[i].offset, sid);
			if (res.code != RESULT_SUCCESS) {
				goto done;
			}
		}
	}
	for (u32 fid = 0; fid < r->header.functionCount; fid++) {
		const u8 *code = NULL;
		u32 size = 0;
		if (hbc_get_function_bytecode (hbc, fid, &code, &size).code != RESULT_SUCCESS || !code || !size) {
			continue;
		}
		const u32 offset = r->function_headers[fid].offset;
		bool has_marker = false;
		for (u32 pc = 0; pc < size;) {
			u8 op = code[pc];
			const Instruction *inst = (op < isa.count)? &isa.instructions[op]: NULL;
			if (!inst || !inst->name || !inst->binary_size) {
				break;
			}
			u32 values[6];
			size_t decoded_size = _hbc_decode_operands (inst, code + pc, size - pc, values, NULL);
			if (!decoded_size) {
				break;
			}
			for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
				if (inst->operands[i].operand_meaning != OPERAND_MEANING_STRING_ID) {
					continue;
				}
				u32 sid = values[i];
				if (sid >= sc || !r->strings) {
					continue;
				}
				const char *s = r->strings[sid];
				if (!s || !*s) {
					continue;
				}
				bool marker = is_export_marker (s);
				if (marker) {
					has_marker = true;
				}
				if (! (seen[sid] & SEEN_IMP)) {
					seen[sid] |= SEEN_IMP;
					res = scan_hint_matches (out, s, fid, offset + pc, sid, &seen[sid]);
					if (res.code != RESULT_SUCCESS) {
						goto done_scan;
					}
				}
			}
			pc += (u32)decoded_size;
		}
		if (!has_marker) {
			continue;
		}
		for (u32 pc = 0; pc < size;) {
			u8 op = code[pc];
			const Instruction *inst = (op < isa.count)? &isa.instructions[op]: NULL;
			if (!inst || !inst->name || !inst->binary_size) {
				break;
			}
			u32 values[6];
			size_t decoded_size = _hbc_decode_operands (inst, code + pc, size - pc, values, NULL);
			if (!decoded_size) {
				break;
			}
			if (!is_export_store (inst->name)) {
				pc += (u32)decoded_size;
				continue;
			}
			for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
				if (inst->operands[i].operand_meaning != OPERAND_MEANING_STRING_ID) {
					continue;
				}
				u32 sid = values[i];
				if (sid >= sc || !r->strings || (seen[sid] & SEEN_EXP)) {
					continue;
				}
				const char *s = r->strings[sid];
				if (!s || !*s || is_export_marker (s)) {
					continue;
				}
				seen[sid] |= SEEN_EXP;
				res = binding_add (out, HBC_BINDING_EXPORT, "module", s, NULL, fid, offset + pc, sid);
				if (res.code != RESULT_SUCCESS) {
					goto done_scan;
				}
			}
			pc += (u32)decoded_size;
		}
	}
done_scan:
done:
	free (seen);
	if (res.code != RESULT_SUCCESS) {
		hbc_free_bindings (out);
	}
	return res;
}

void hbc_free_bindings(HBCBindings *bindings) {
	if (!bindings || !bindings->bindings) {
		return;
	}
	for (u32 i = 0; i < bindings->count; i++) {
		free (bindings->bindings[i].name);
		free (bindings->bindings[i].module);
	}
	free (bindings->bindings);
	bindings->bindings = NULL;
	bindings->count = 0;
}

static char *dup_range(const char *s, size_t n) {
	char *ret = (char *)malloc (n + 1);
	if (!ret) {
		return NULL;
	}
	memcpy (ret, s, n);
	ret[n] = 0;
	return ret;
}

static char *package_from_path(const char *s) {
	const char *nm = strstr (s, "node_modules/");
	if (nm) {
		const char *p = nm + strlen ("node_modules/");
		const char *end;
		if (*p == '@') {
			const char *scope_end = strchr (p, '/');
			if (!scope_end) {
				return strdup (p);
			}
			end = strchr (scope_end + 1, '/');
		} else {
			end = strchr (p, '/');
		}
		return end? dup_range (p, (size_t) (end - p)): strdup (p);
	}
	if (s[0] == '@') {
		const char *scope_end = strchr (s, '/');
		if (scope_end) {
			const char *end = strchr (scope_end + 1, '/');
			return end? dup_range (s, (size_t) (end - s)): strdup (s);
		}
	}
	return NULL;
}

static bool module_eq(const HBCModule *m, const char *kind, const char *name) {
	return m->kind && kind && !strcmp (m->kind, kind) && m->name && name && !strcmp (m->name, name);
}

static Result module_add(HBCModules *out, const char *kind, const char *name, const char *path, const char *version, u32 function_id, u32 offset, u32 string_id, bool inferred) {
	if (!name || !*name) {
		return SUCCESS_RESULT ();
	}
	for (u32 i = 0; i < out->count; i++) {
		if (module_eq (&out->modules[i], kind, name)) {
			return SUCCESS_RESULT ();
		}
	}
	HBCModule *nm = realloc (out->modules, (out->count + 1) * sizeof (HBCModule));
	if (!nm) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "OOM");
	}
	out->modules = nm;
	HBCModule *m = &nm[out->count++];
	*m = (HBCModule){
		.name = strdup (name),
		.path = path? strdup (path): NULL,
		.version = version? strdup (version): NULL,
		.kind = kind,
		.function_id = function_id,
		.offset = offset,
		.string_id = string_id,
		.inferred = inferred,
};
	if (!m->name || (path && !m->path) || (version && !m->version)) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "OOM");
	}
	return SUCCESS_RESULT ();
}

Result hbc_list_modules(HBC *hbc, HBCModules *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "invalid args");
	}
	memset (out, 0, sizeof (*out));
	HBCReader *r = &hbc->reader;
	if (r->header.cjsModuleCount > 0 && r->header.version >= 77 && r->cjs_modules) {
		for (u32 i = 0; i < r->header.cjsModuleCount; i++) {
			u32 sid = r->cjs_modules[i].symbol_id;
			const char *s = (sid < r->header.stringCount && r->strings)? r->strings[sid]: NULL;
			if (!s || !*s) {
				continue;
			}
			char *pkg = package_from_path (s);
			if (pkg) {
				Result res = module_add (out, "package", pkg, s, NULL, 0, r->cjs_modules[i].offset, sid, true);
				free (pkg);
				if (res.code != RESULT_SUCCESS) {
					hbc_free_modules (out);
					return res;
				}
			} else {
				Result res = module_add (out, "cjs", s, s, NULL, 0, r->cjs_modules[i].offset, sid, false);
				if (res.code != RESULT_SUCCESS) {
					hbc_free_modules (out);
					return res;
				}
			}
		}
	}

	HBCBindings bindings = { 0 };
	Result res = hbc_scan_bindings (hbc, &bindings);
	if (res.code != RESULT_SUCCESS) {
		hbc_free_modules (out);
		return res;
	}
	for (u32 i = 0; i < bindings.count; i++) {
		HBCBinding *b = &bindings.bindings[i];
		if (b->type != HBC_BINDING_IMPORT) {
			continue;
		}
		const char *name = b->module? b->module: b->name;
		if (!name || !*name || !strcmp (name, "commonjs")) {
			name = b->name;
		}
		res = module_add (out, b->kind? b->kind: "js", name, b->name, NULL, b->function_id, b->offset, b->string_id, true);
		if (res.code != RESULT_SUCCESS) {
			hbc_free_bindings (&bindings);
			hbc_free_modules (out);
			return res;
		}
	}
	hbc_free_bindings (&bindings);
	return SUCCESS_RESULT ();
}

void hbc_free_modules(HBCModules *modules) {
	if (!modules || !modules->modules) {
		return;
	}
	for (u32 i = 0; i < modules->count; i++) {
		free (modules->modules[i].name);
		free (modules->modules[i].path);
		free (modules->modules[i].version);
	}
	free (modules->modules);
	modules->modules = NULL;
	modules->count = 0;
}

/* Encoding functions */

Result hbc_enc(
	const char *asm_line,
	u32 bytecode_version,
	HBCEncBuf *out) {

	if (!asm_line || !out || !out->buffer) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	if (bytecode_version == 0) {
		bytecode_version = 96;
	}

	HBCEncoder encoder;
	RETURN_IF_ERROR (hbc_encoder_init (&encoder, bytecode_version));

	HBCEncodedInstruction instruction;
	Result res = hbc_encoder_parse_instruction (&encoder, asm_line, &instruction);
	if (res.code != RESULT_SUCCESS) {
		hbc_encoder_cleanup (&encoder);
		return res;
	}

	size_t bytes_written = 0;
	res = hbc_encoder_encode_instruction (&encoder, &instruction, out->buffer, out->buffer_size, &bytes_written);
	hbc_encoder_cleanup (&encoder);

	if (res.code != RESULT_SUCCESS) {
		return res;
	}

	out->bytes_written = bytes_written;
	return SUCCESS_RESULT ();
}

Result hbc_enc_multi(
	const char *asm_text,
	u32 bytecode_version,
	HBCEncBuf *out) {

	if (!asm_text || !out || !out->buffer) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments");
	}

	if (bytecode_version == 0) {
		bytecode_version = 96;
	}

	HBCEncoder encoder;
	RETURN_IF_ERROR (hbc_encoder_init (&encoder, bytecode_version));

	size_t bytes_written = 0;
	Result res = hbc_encoder_encode_instructions (&encoder, asm_text, out->buffer, out->buffer_size, &bytes_written);
	hbc_encoder_cleanup (&encoder);

	if (res.code != RESULT_SUCCESS) {
		return res;
	}

	out->bytes_written = bytes_written;
	return SUCCESS_RESULT ();
}

void hbc_free_insns(HBCInsn *insns, u32 count) {
	if (!insns || count == 0) {
		return;
	}
	for (u32 i = 0; i < count; i++) {
		free ((void *)insns[i].mnemonic);
		free (insns[i].text);
	}
	free (insns);
}
