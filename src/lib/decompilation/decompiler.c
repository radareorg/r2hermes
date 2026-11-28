/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <hbc/decompilation/decompiler.h>
#include <hbc/decompilation/token.h>
#include <hbc/parser.h>
#include <hbc/bytecode.h>
#include <hbc/disasm.h>
#include <hbc/decompilation/translator.h>
#include <hbc/opcodes.h>
#include <hbc/decompilation/literals.h>
#include "../hbc_internal.h"

#define ARRAY_LITERAL_NAME "$hbc_array_%08x_%u"
#define ARRAY_LITERAL_MIN_POOL_BYTES 128

/* Ensure that the function's bytecode buffer is loaded into memory. */
/**
 * Load bytecode for a function using the state.
 */
static Result ensure_function_bytecode_loaded_from_state(HBC *hbc, FunctionHeader *function_header, u32 function_id) {
	if (!hbc || !function_header) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "ensure: state or header NULL");
	}
	if (function_header->bytecode) {
		return SUCCESS_RESULT ();
	}

	/* Recover the canonical size for deduplicated functions, which encode
	 * bytecodeSizeInBytes == 0 while pointing at a shared body. */
	if (function_header->bytecodeSizeInBytes == 0) {
		function_header->bytecodeSizeInBytes = _hbc_reader_resolve_deduped_size (&hbc->reader, function_header);
	}

	/* Get bytecode from state */
	const u8 *bytecode_ptr = NULL;
	u32 bytecode_size = 0;
	RETURN_IF_ERROR (hbc_get_function_bytecode (hbc, function_id, &bytecode_ptr, &bytecode_size));

	/* Allocate and copy bytecode */
	function_header->bytecode = (u8 *)malloc (bytecode_size);
	if (!function_header->bytecode) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate bytecode buffer");
	}
	memcpy (function_header->bytecode, bytecode_ptr, bytecode_size);
	function_header->bytecodeSizeInBytes = bytecode_size;

	return SUCCESS_RESULT ();
}

static Result ensure_function_bytecode_loaded(HBCReader *reader, u32 function_id) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "ensure: reader NULL");
	}
	if (function_id >= reader->header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "ensure: bad fid");
	}
	FunctionHeader *function_header = &reader->function_headers[function_id];
	if (function_header->bytecode) {
		return SUCCESS_RESULT ();
	}

	/* Recover the canonical size for deduplicated functions, which encode
	 * bytecodeSizeInBytes == 0 while pointing at a shared body. */
	if (function_header->bytecodeSizeInBytes == 0) {
		function_header->bytecodeSizeInBytes = _hbc_reader_resolve_deduped_size (reader, function_header);
	}

	/* Skip invalid offsets */
	if (function_header->offset == 0) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Bytecode offset is zero");
	}
	if (function_header->offset >= r_buf_size (reader->file_buffer)) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Bytecode offset beyond file size");
	}
	if (function_header->bytecodeSizeInBytes > r_buf_size (reader->file_buffer) - function_header->offset) {
		/* Truncate to file size */
		function_header->bytecodeSizeInBytes = r_buf_size (reader->file_buffer) - function_header->offset;
	}

	function_header->bytecode = (u8 *)malloc (function_header->bytecodeSizeInBytes);
	if (!function_header->bytecode) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate bytecode buffer");
	}
	if ((u32)r_buf_read_at (reader->file_buffer, function_header->offset, function_header->bytecode, function_header->bytecodeSizeInBytes) != function_header->bytecodeSizeInBytes) {
		free (function_header->bytecode);
		function_header->bytecode = NULL;
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read bytecode");
	}
	return SUCCESS_RESULT ();
}

/* Small dynamic set of u32, optimized with bitmap for addresses */
typedef struct {
	RVecHBCU32 data;
	u8 *bitmap; /* bitmap for fast lookup, size = max_addr / 8 + 1 */
	u32 bitmap_size; /* in bytes */
} U32Set;
static Result u32set_init(U32Set *s, u32 max_addr) {
	if (!s) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "u32set init");
	}
	s->bitmap_size = ((u64)max_addr + 7) / 8;
	s->bitmap = (u8 *)calloc (s->bitmap_size, 1);
	if (!s->bitmap) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "u32set bitmap");
	}
	return SUCCESS_RESULT ();
}

static void u32set_free(U32Set *s) {
	if (!s) {
		return;
	}
	RVecHBCU32_fini (&s->data);
	free (s->bitmap);
	s->bitmap = NULL;
	s->bitmap_size = 0;
}
static bool u32set_contains(const U32Set *s, u32 v) {
	if (!s || !s->bitmap || v / 8 >= s->bitmap_size) {
		return false;
	}
	return (s->bitmap[v / 8] & (1 << (v % 8))) != 0;
}
static Result u32set_add(U32Set *s, u32 v) {
	if (!s) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "u32set");
	}
	if (u32set_contains (s, v)) {
		return SUCCESS_RESULT ();
	}
	/* Set the bit in bitmap with bounds check */
	if (s->bitmap) {
		if (v / 8 >= s->bitmap_size) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "u32set value out of bitmap bounds");
		}
		s->bitmap[v / 8] |= (1 << (v % 8));
	}
	RVecHBCU32_push_back (&s->data, &v);
	return SUCCESS_RESULT ();
}

typedef Result(*TargetCallback)(u32 target, void *ctx);

static Result add_target_to_set(u32 target, void *ctx) {
	return u32set_add ((U32Set *)ctx, target);
}

static Result add_target_to_jumplist(u32 target, void *ctx) {
	return _hbc_add_jump_target ((DecompiledFunctionBody *)ctx, target);
}

static Result for_each_branch_target(const ParsedInstruction *insn, u32 func_sz, bool first_only, TargetCallback cb, void *ctx) {
	if (!insn || !insn->inst || !cb) {
		return SUCCESS_RESULT ();
	}
	for (int j = 0; j < 6; j++) {
		if (!_hbc_operand_is_addr (insn->inst, j)) {
			continue;
		}
		u32 tgt = _hbc_compute_target_address (insn, j);
		if (tgt <= func_sz) {
			RETURN_IF_ERROR (cb (tgt, ctx));
		}
		if (first_only) {
			break;
		}
	}
	if (!insn->switch_jump_table || !insn->switch_jump_table_size) {
		return SUCCESS_RESULT ();
	}
	for (u32 k = 0; k < insn->switch_jump_table_size; k++) {
		u32 tgt = insn->switch_jump_table[k];
		if (tgt <= func_sz) {
			RETURN_IF_ERROR (cb (tgt, ctx));
		}
	}
	return SUCCESS_RESULT ();
}

static Result append_indent(RStrBuf *sb, int level) {
	for (int i = 0; i < level; i++) {
		RETURN_IF_ERROR (r_strbuf_append (sb, "  "));
	}
	return SUCCESS_RESULT ();
}

static Result emit_close_brace(HermesDecompiler *state, RStrBuf *out) {
	state->indent_level--;
	RETURN_IF_ERROR (append_indent (out, state->indent_level));
	return HBC_TO_RESULT (r_strbuf_append (out, "}\n"));
}

/* Labels always start at column 0. empty_stmt adds a ';' so the label can
 * legally precede a closing brace. */
static Result emit_label(RStrBuf *out, u64 addr, bool empty_stmt) {
	return HBC_TO_RESULT (r_strbuf_appendf (out, empty_stmt? "loc_%08llx:;\n": "loc_%08llx:\n", (unsigned long long)addr));
}

static Result emit_goto(RStrBuf *out, u64 addr) {
	return HBC_TO_RESULT (r_strbuf_appendf (out, "goto loc_%08llx;\n", (unsigned long long)addr));
}

/* Reconstruct a SwitchImm jump table as a real switch dispatch. The table maps
 * each value in [minVal, minVal+size) to a function-relative target; entries
 * equal to the default target are gaps and fold into `default:`. The case bodies
 * remain as the loc_* labels emitted at those targets. The header line's indent
 * is emitted by the caller. */
static Result emit_switch_block(HermesDecompiler *state, RStrBuf *out, const ParsedInstruction *insn) {
	const u64 fbase = state->options.function_base;
	const int minval = (int) (int32_t)insn->arg4;
	const u32 default_target = _hbc_compute_target_address (insn, 2);
	RETURN_IF_ERROR (r_strbuf_appendf (out, "switch (r%u) {\n", (unsigned)insn->arg1));
	state->indent_level++;
	for (u32 i = 0; i < insn->switch_jump_table_size;) {
		const u32 tgt = insn->switch_jump_table[i];
		if (tgt == default_target) {
			i++;
			continue;
		}
		/* Group consecutive case values that share a target into stacked
		 * fallthrough labels ending in a single goto. */
		u32 j = i;
		while (j + 1 < insn->switch_jump_table_size && insn->switch_jump_table[j + 1] == tgt) {
			j++;
		}
		for (u32 k = i; k <= j; k++) {
			RETURN_IF_ERROR (append_indent (out, state->indent_level));
			RETURN_IF_ERROR (r_strbuf_appendf (out, "case %d:", minval + (int)k));
			if (k < j) {
				RETURN_IF_ERROR (r_strbuf_append (out, "\n"));
			} else {
				RETURN_IF_ERROR (r_strbuf_append (out, " "));
				RETURN_IF_ERROR (emit_goto (out, fbase + tgt));
			}
		}
		i = j + 1;
	}
	RETURN_IF_ERROR (append_indent (out, state->indent_level));
	RETURN_IF_ERROR (r_strbuf_append (out, "default: "));
	RETURN_IF_ERROR (emit_goto (out, fbase + default_target));
	state->indent_level--;
	RETURN_IF_ERROR (append_indent (out, state->indent_level));
	return HBC_TO_RESULT (r_strbuf_append (out, "}\n"));
}

static Result token_string_clear_tokens(HbcTokenString *ts) {
	if (!ts) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "token_string_clear_tokens: ts NULL");
	}
	ParsedInstruction *asm_ref = ts->assembly;
	_hbc_token_string_cleanup (ts);
	ts->assembly = asm_ref;
	return SUCCESS_RESULT ();
}

static int cmp_u32(const void *a, const void *b) {
	u32 aa = *(const u32 *)a;
	u32 bb = *(const u32 *)b;
	return (aa > bb) - (aa < bb);
}

static NestedFrame nested_frame(u32 start, u32 end) {
	return (NestedFrame){ .start_address = start, .end_address = end };
}

static DowhileLoop dowhile_loop(u32 top, u32 back_edge) {
	return (DowhileLoop){ .top = top, .back_edge = back_edge, .guard_pos = UINT32_MAX };
}

static ForeverLoop forever_loop(u32 top, u32 exit) {
	return (ForeverLoop){ .top = top, .exit = exit };
}

static bool forin_is_continue_target(const DecompiledFunctionBody *fb, u32 addr) {
	u32 *target;
	R_VEC_FOREACH (&fb->forin_continue_targets, target) {
		if (*target == addr) {
			return true;
		}
	}
	return false;
}

static int dowhile_loop_at_top(const DecompiledFunctionBody *fb, u32 addr) {
	u32 i = 0;
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		if (loop->top == addr) {
			return (int)i;
		}
		i++;
	}
	return -1;
}

static int dowhile_loop_at_backedge(const DecompiledFunctionBody *fb, u32 pos) {
	u32 i = 0;
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		if (loop->back_edge == pos) {
			return (int)i;
		}
		i++;
	}
	return -1;
}

/* True when the statement at `pos` is a do-while back-edge; that jump renders
 * as `} while (cond);` instead of a goto. Back-edge positions are unique per
 * loop, so position alone identifies it (the raw jump target may have been
 * DCE'd and snapped to a later surviving statement as the loop top). */
static bool dowhile_is_back_edge(const DecompiledFunctionBody *fb, u32 pos) {
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		if (loop->back_edge == pos) {
			return true;
		}
	}
	return false;
}

static bool jump_is_unconditional(const HbcToken *head);
static u32 jump_target_of(const HbcToken *head);

static Environment *envmap_get(const DecompiledFunctionBody *fb, int reg) {
	if (!fb || reg < 0) {
		return NULL;
	}
	if ((u32)reg >= fb->local_items_count) {
		return NULL;
	}
	return fb->local_items[reg];
}

static Result envmap_set(DecompiledFunctionBody *fb, int reg, Environment *env) {
	if (!fb || reg < 0) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "envmap_set args");
	}
	u32 need = (u32)reg + 1;
	if (need > fb->local_items_capacity) {
		u32 nc = fb->local_items_capacity? fb->local_items_capacity: 8;
		while (nc < need) {
			nc *= 2;
		}
		Environment **na = (Environment **)realloc (fb->local_items, nc * sizeof (Environment *));
		if (!na) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom envmap");
		}
		for (u32 i = fb->local_items_capacity; i < nc; i++) {
			na[i] = NULL;
		}
		fb->local_items = na;
		fb->local_items_capacity = nc;
	}
	if (need > fb->local_items_count) {
		for (u32 i = fb->local_items_count; i < need; i++) {
			fb->local_items[i] = NULL;
		}
		fb->local_items_count = need;
	}
	fb->local_items[reg] = env;
	return SUCCESS_RESULT ();
}

/* Allocate an Environment owned by fb, chained under parent */
static Environment *env_new(DecompiledFunctionBody *fb, Environment *parent) {
	Environment *env = R_NEW0 (Environment);
	env->parent_environment = parent;
	env->nesting_quantity = parent? (parent->nesting_quantity + 1): 0;
	env->captured_level = -1;
	RVecEnvironmentPtr_push_back (&fb->owned_environments, &env);
	return env;
}

/* Get or create a stable synthetic environment standing in for the captured
 * scope `level` hops up the lexical chain. Reused across get_environment sites
 * so the same captured scope yields consistent slot names within a function. */
static Environment *env_for_captured_level(DecompiledFunctionBody *fb, int level) {
	Environment **envp;
	R_VEC_FOREACH (&fb->owned_environments, envp) {
		if ((*envp)->captured_level == level) {
			return *envp;
		}
	}
	Environment *env = env_new (fb, NULL);
	env->captured_level = level;
	return env;
}

static Result environment_slot_set(Environment *env, int slot_index, const char *name) {
	if (!env || slot_index < 0 || !name) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "environment_slot_set args");
	}
	if (slot_index >= env->slot_capacity) {
		int nc = env->slot_capacity? env->slot_capacity: 4;
		while (nc <= slot_index) {
			nc *= 2;
		}
		char **na = (char **)realloc (env->slot_index_to_varname, (size_t)nc * sizeof (char *));
		if (!na) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom env slots");
		}
		for (int i = env->slot_capacity; i < nc; i++) {
			na[i] = NULL;
		}
		env->slot_index_to_varname = na;
		env->slot_capacity = nc;
	}
	if (!env->slot_index_to_varname[slot_index]) {
		env->slot_index_to_varname[slot_index] = strdup (name);
		if (!env->slot_index_to_varname[slot_index]) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom strdup");
		}
	}
	if (slot_index + 1 > env->var_count) {
		env->var_count = slot_index + 1;
	}
	return SUCCESS_RESULT ();
}

static const char *environment_slot_get(Environment *env, int slot_index) {
	if (!env || slot_index < 0 || slot_index >= env->slot_capacity) {
		return NULL;
	}
	return env->slot_index_to_varname? env->slot_index_to_varname[slot_index]: NULL;
}

/* Resolve the variable name of an environment slot, naming it on first use */
static Result env_slot_resolve(Environment *env, int slot_index, const char **name, bool *first) {
	*name = environment_slot_get (env, slot_index);
	if (first) {
		*first = (*name == NULL);
	}
	if (!*name) {
		char namebuf[64];
		if (env->captured_level >= 0) {
			snprintf (namebuf, sizeof (namebuf), "_env%d_slot%d", env->captured_level, slot_index);
		} else {
			snprintf (namebuf, sizeof (namebuf), "_closure%d_slot%d", env->nesting_quantity, slot_index);
		}
		RETURN_IF_ERROR (environment_slot_set (env, slot_index, namebuf));
		*name = environment_slot_get (env, slot_index);
	}
	return SUCCESS_RESULT ();
}

/* An open if-block. `end` is where it closes (`}`). When `else_end` is nonzero
 * the then-branch ended in `goto end_addr`, so the close becomes `} else {` and
 * the block stays open (with end=else_end) until the join at `else_end`.
 * `goto_pos` is the trailing then-goto to suppress. */
typedef struct {
	u32 end;
	u32 else_end;
	u32 goto_pos;
} IfFrame;

/* An if/else region recovered from `if (c) { then; goto END; } <else> END:`. */
typedef struct {
	u32 cond_pos; /* the if-condition jump */
	u32 else_addr; /* if-block close / else entry */
	u32 end_addr; /* else-block close (join) */
	u32 goto_pos; /* trailing then-goto, suppressed */
	bool active; /* set once the if is opened as a structured block */
} IfElseRegion;

R_VEC_TYPE(RVecIfFrame, IfFrame)
R_VEC_TYPE(RVecIfElseRegion, IfElseRegion)

static IfFrame if_frame(u32 end, u32 else_end, u32 goto_pos) {
	return (IfFrame){ .end = end, .else_end = else_end, .goto_pos = goto_pos };
}

static IfElseRegion ifelse_region(u32 cond_pos, u32 else_addr, u32 end_addr, u32 goto_pos) {
	return (IfElseRegion){ .cond_pos = cond_pos, .else_addr = else_addr, .end_addr = end_addr, .goto_pos = goto_pos };
}

/* Output code helper struct and cleanup */
typedef struct {
	u32 *frame_starts;
	u32 *frame_ends;
	RVecIfFrame if_block_stack;
	RVecIfElseRegion ifelse;
} OutputBuffers;

static inline void output_buffers_fini(OutputBuffers *ob) {
	free (ob->frame_starts);
	free (ob->frame_ends);
	RVecIfFrame_fini (&ob->if_block_stack);
	RVecIfElseRegion_fini (&ob->ifelse);
}

/* Close (or convert to `} else {`) if-blocks whose end is at or before pos;
 * UINT32_MAX pops all. */
static Result close_if_blocks(HermesDecompiler *state, RStrBuf *out, OutputBuffers *ob, u32 pos) {
	while (!RVecIfFrame_empty (&ob->if_block_stack)) {
		IfFrame *top = RVecIfFrame_last (&ob->if_block_stack);
		if (top->end > pos) {
			break;
		}
		if (top->else_end != 0 && top->else_end > pos && pos != UINT32_MAX) {
			/* then-branch closed at the else entry: open the else clause */
			state->indent_level--;
			RETURN_IF_ERROR (append_indent (out, state->indent_level));
			RETURN_IF_ERROR (r_strbuf_append (out, "} else {\n"));
			state->indent_level++;
			top->end = top->else_end;
			top->else_end = 0;
			top->goto_pos = 0;
			continue;
		}
		RVecIfFrame_pop_back (&ob->if_block_stack);
		RETURN_IF_ERROR (emit_close_brace (state, out));
	}
	return SUCCESS_RESULT ();
}

static BasicBlock *find_block_by_start(DecompiledFunctionBody *fb, u32 start) {
	if (!fb) {
		return NULL;
	}
	BasicBlock **bbp;
	R_VEC_FOREACH (&fb->basic_blocks, bbp) {
		BasicBlock *bb = *bbp;
		if (bb && bb->start_address == start) {
			return bb;
		}
	}
	return NULL;
}

typedef struct {
	DecompiledFunctionBody *fb;
	BasicBlock *bb;
} ChildAddCtx;

static Result add_target_as_child(u32 target, void *ctx) {
	ChildAddCtx *c = (ChildAddCtx *)ctx;
	if (!c || !c->fb || !c->bb) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "add_target_as_child ctx");
	}
	BasicBlock *child = find_block_by_start (c->fb, target);
	if (!child) {
		return SUCCESS_RESULT ();
	}
	RVecBasicBlockPtr_push_back (&c->bb->child_nodes, &child);
	return SUCCESS_RESULT ();
}

Result _hbc_function_body_init(DecompiledFunctionBody *body, u32 function_id, FunctionHeader *function_object, bool is_global) {
	if (!body || !function_object) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "fb_init args");
	}
	memset (body, 0, sizeof (*body));
	body->is_global = is_global;
	body->function_id = function_id;
	body->function_object = function_object;
	return SUCCESS_RESULT ();
}

static void address_labels_free(AddressLabels *arr, u32 count) {
	if (!arr) {
		return;
	}
	for (u32 i = 0; i < count; i++) {
		for (u32 k = 0; k < arr[i].label_count; k++) {
			free (arr[i].labels[k]);
		}
		free (arr[i].labels);
	}
	free (arr);
}

void _hbc_function_body_cleanup(DecompiledFunctionBody *body) {
	if (!body) {
		return;
	}
	free (body->function_name);
	address_labels_free (body->try_starts, body->try_starts_count);
	address_labels_free (body->try_ends, body->try_ends_count);
	address_labels_free (body->catch_targets, body->catch_targets_count);
	free (body->jump_anchors);
	free (body->ret_anchors);
	free (body->throw_anchors);
	RVecHBCU32_fini (&body->jump_targets);
	BasicBlock **bbp;
	R_VEC_FOREACH (&body->basic_blocks, bbp) {
		BasicBlock *bb = *bbp;
		RVecHBCU32_fini (&bb->jump_targets);
		RVecBasicBlockPtr_fini (&bb->child_nodes);
		RVecBasicBlockPtr_fini (&bb->parent_nodes);
		RVecBasicBlockPtr_fini (&bb->error_handling_child_nodes);
		RVecBasicBlockPtr_fini (&bb->error_handling_parent_nodes);
		free (bb);
	}
	RVecBasicBlockPtr_fini (&body->basic_blocks);
	RVecNestedFrame_fini (&body->nested_frames);
	RVecHBCU32_fini (&body->forin_continue_targets);
	RVecDowhileLoop_fini (&body->dowhile_loops);
	RVecForeverLoop_fini (&body->forever_loops);
	Environment **envp;
	R_VEC_FOREACH (&body->owned_environments, envp) {
		Environment *env = *envp;
		if (env->slot_index_to_varname) {
			for (int si = 0; si < env->slot_capacity; si++) {
				free (env->slot_index_to_varname[si]);
			}
			free (env->slot_index_to_varname);
		}
		free (env);
	}
	RVecEnvironmentPtr_fini (&body->owned_environments);
	free (body->local_items);
	HbcTokenString *statement;
	R_VEC_FOREACH (&body->statements, statement) {
		_hbc_token_string_cleanup (statement);
	}
	RVecHbcTokenString_fini (&body->statements);
	_hbc_parsed_instruction_list_free (&body->instructions);
	memset (body, 0, sizeof (*body));
}

Result _hbc_add_jump_target(DecompiledFunctionBody *body, u32 address) {
	if (!body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_add_jump_target: body");
	}
	u32 *target;
	R_VEC_FOREACH (&body->jump_targets, target) {
		if (*target == address) {
			return SUCCESS_RESULT ();
		}
	}
	RVecHBCU32_push_back (&body->jump_targets, &address);
	return SUCCESS_RESULT ();
}

Result _hbc_create_basic_block(DecompiledFunctionBody *body, u32 start_address, u32 end_address) {
	if (!body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "create_bb body");
	}
	BasicBlock *bb = R_NEW0 (BasicBlock);
	bb->start_address = start_address;
	bb->end_address = end_address;
	bb->stay_visible = true;
	RVecBasicBlockPtr_push_back (&body->basic_blocks, &bb);
	return SUCCESS_RESULT ();
}

/* Build a control-flow graph using simple leader splitting and edge wiring */
Result _hbc_build_control_flow_graph(HBCReader *reader, u32 function_id, ParsedInstructionList *list, DecompiledFunctionBody *out_body) {
	if (!reader || !list || !out_body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "build_cfg args");
	}
	FunctionHeader *fh = &reader->function_headers[function_id];
	RETURN_IF_ERROR (_hbc_function_body_init (out_body, function_id, fh, function_id == reader->header.globalCodeIndex));
	/* Leaders: entry, jump targets, fallthrough after terminators */
	U32Set leaders = { 0 };
	u32 func_sz = fh->bytecodeSizeInBytes;
	u32 target_limit = func_sz? (func_sz - 1): 0;
	RETURN_IF_ERROR (u32set_init (&leaders, func_sz));
	u32set_add (&leaders, 0);
	for (u32 i = 0; i < list->count; i++) {
		ParsedInstruction *ins = &list->instructions[i];
		RETURN_IF_ERROR (for_each_branch_target (ins, target_limit, false, add_target_to_set, &leaders));
		bool term = _hbc_is_jump_instruction (ins->opcode) || ins->opcode == OP_Ret || ins->opcode == OP_Throw;
		if (term && ins->next_pos < func_sz) {
			RETURN_IF_ERROR (u32set_add (&leaders, ins->next_pos));
		}
	}
	/* Create blocks by scanning instructions and cutting at leaders */
	for (u32 i = 0; i < list->count; i++) {
		ParsedInstruction *ins = &list->instructions[i];
		u32 start = ins->original_pos;
		if (!u32set_contains (&leaders, start)) {
			continue;
		}
		/* find end = next leader or function end */
		u32 end = fh->bytecodeSizeInBytes; /* default */
		for (u32 j = i + 1; j < list->count; j++) {
			if (u32set_contains (&leaders, list->instructions[j].original_pos)) {
				end = list->instructions[j].original_pos;
				break;
			}
		}
		RETURN_IF_ERROR (_hbc_create_basic_block (out_body, start, end));
	}
	/* Anchor and wire edges */
	BasicBlock **bbp;
	R_VEC_FOREACH (&out_body->basic_blocks, bbp) {
		BasicBlock *bb = *bbp;
		/* find last instruction in this block */
		ParsedInstruction *last = NULL;
		ParsedInstruction *first = NULL;
		for (u32 k = 0; k < list->count; k++) {
			ParsedInstruction *ins = &list->instructions[k];
			if (ins->original_pos >= bb->start_address && ins->original_pos < bb->end_address) {
				if (!first) {
					first = ins;
				}
				last = ins;
			}
		}
		bb->anchor_instruction = first; /* store start insn */
		if (!last) {
			continue;
		}
		u8 op = last->opcode;
		if (op == OP_Ret) {
			bb->is_unconditional_return_end = true;
			continue;
		}
		if (op == OP_Throw) {
			bb->is_unconditional_throw_anchor = true;
			continue;
		}
		/* Handle switch statements: add edges to all jump table targets */
		if (last->switch_jump_table && last->switch_jump_table_size) {
			ChildAddCtx cctx = { .fb = out_body, .bb = bb };
			RETURN_IF_ERROR (for_each_branch_target (last, target_limit, false, add_target_as_child, &cctx));
			/* switch is unconditional in the sense that one target must be taken */
			bb->is_unconditional_jump_anchor = true;
		}
		if (_hbc_is_jump_instruction (op)) {
			ChildAddCtx cctx = { .fb = out_body, .bb = bb };
			RETURN_IF_ERROR (for_each_branch_target (last, target_limit, false, add_target_as_child, &cctx));
			/* conditional: also add fallthrough */
			bool is_uncond = (op == OP_Jmp || op == OP_JmpLong);
			if (!is_uncond && last->next_pos < fh->bytecodeSizeInBytes) {
				BasicBlock *fall = find_block_by_start (out_body, last->next_pos);
				if (fall) {
					RVecBasicBlockPtr_push_back (&bb->child_nodes, &fall);
				}
			} else if (is_uncond) {
				bb->is_unconditional_jump_anchor = true;
			}
		} else {
			/* normal fallthrough */
			if (last->next_pos < fh->bytecodeSizeInBytes) {
				BasicBlock *fall = find_block_by_start (out_body, last->next_pos);
				if (fall) {
					RVecBasicBlockPtr_push_back (&bb->child_nodes, &fall);
				}
			}
		}
	}
	u32set_free (&leaders);
	return SUCCESS_RESULT ();
}

Result _hbc_decompiler_init(HermesDecompiler *decompiler) {
	if (!decompiler) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Null decompiler pointer");
	}

	decompiler->calldirect_function_ids = NULL;
	decompiler->calldirect_function_ids_count = 0;
	decompiler->calldirect_function_ids_capacity = 0;
	decompiler->decompiled_functions = NULL;
	decompiler->function_in_progress = NULL;
	decompiler->indent_level = 0;
	decompiler->inlining_function = false;
	decompiler->inline_depth = 0;
	decompiler->output_truncated = false;
	decompiler->truncation_marker_emitted = false;
	decompiler->hbc = NULL; /* Will be set if using state-based API */
	decompiler->options.pretty_literals = true;
	decompiler->options.suppress_comments = false;
	decompiler->literal_policy = LITERALS_PRETTY_ALWAYS;
	decompiler->array_uses = NULL;
	RVecArrayLiteralUse_init (&decompiler->first_array_uses);
	decompiler->replaced_array_bytes = 0;

	r_strbuf_init (&decompiler->array_definitions);
	r_strbuf_init (&decompiler->output);

	return SUCCESS_RESULT ();
}

Result _hbc_decompiler_init_with_state(HermesDecompiler *decompiler, HBC *hbc) {
	if (!decompiler || !hbc) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Null decompiler or state pointer");
	}

	/* Initialize common fields */
	RETURN_IF_ERROR (_hbc_decompiler_init (decompiler));

	/* Store state reference */
	decompiler->hbc = hbc;

	return SUCCESS_RESULT ();
}

Result _hbc_decompiler_cleanup(HermesDecompiler *decompiler) {
	if (!decompiler) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Null decompiler pointer");
	}

	free (decompiler->calldirect_function_ids);
	decompiler->calldirect_function_ids = NULL;
	free (decompiler->decompiled_functions);
	decompiler->decompiled_functions = NULL;
	free (decompiler->function_in_progress);
	decompiler->function_in_progress = NULL;
	/* The hbc state may be owned by the caller; never freed here */
	decompiler->hbc = NULL;
	ht_uu_free (decompiler->array_uses);
	RVecArrayLiteralUse_fini (&decompiler->first_array_uses);
	r_strbuf_fini (&decompiler->array_definitions);
	r_strbuf_fini (&decompiler->output);
	return SUCCESS_RESULT ();
}

static Result decompile_emit(HermesDecompiler *dec, u32 func_count, u32 version, bool single, u32 fid, RStrBuf *out);

Result _hbc_decompile_file(const char *input_file, const char *output_file, LiteralsPrettyPolicy policy, bool suppress_comments) {
	Result result;
	HermesDecompiler decompiler;
	HBCReader reader;

	// Initialize structs
	result = _hbc_decompiler_init (&decompiler);
	if (result.code != RESULT_SUCCESS) {
		return result;
	}

	result = _hbc_reader_init (&reader);
	if (result.code != RESULT_SUCCESS) {
		_hbc_decompiler_cleanup (&decompiler);
		return result;
	}

	// Store file paths
	decompiler.input_file = (char *)input_file;
	decompiler.output_file = (char *)output_file;
	decompiler.hbc_reader = &reader;

	result = _hbc_reader_read_whole_file (&reader, input_file);
	if (result.code != RESULT_SUCCESS) {
		_hbc_reader_cleanup (&reader);
		_hbc_decompiler_cleanup (&decompiler);
		return result;
	}

	// Produce decompilation into a temporary buffer, then write to file/stdout
	RStrBuf sb;
	r_strbuf_init (&sb);
	decompiler.options = (HBCDecompOptions){ .suppress_comments = suppress_comments };
	decompiler.literal_policy = policy;
	result = decompile_emit (&decompiler, reader.header.functionCount, reader.header.version, false, 0, &sb);
	if (result.code != RESULT_SUCCESS) {
		r_strbuf_fini (&sb);
		_hbc_reader_cleanup (&reader);
		return result;
	}

	FILE *out = stdout;
	if (output_file) {
		out = fopen (output_file, "w");
		if (!out) {
			r_strbuf_fini (&sb);
			_hbc_reader_cleanup (&reader);
			return ERROR_RESULT (RESULT_ERROR_FILE_NOT_FOUND, "Failed to open output file for writing");
		}
	}
	fputs (R_STRBUF_SAFEGET (&sb), out);
	if (output_file && out != stdout) {
		fclose (out);
	}
	r_strbuf_fini (&sb);

	// Cleanup
	_hbc_reader_cleanup (&reader);
	return SUCCESS_RESULT ();
}

static Result flush_decompiled_output(HermesDecompiler *dec, RStrBuf *out, size_t header_length) {
	const char *text = R_STRBUF_SAFEGET (&dec->output);
	if (!r_strbuf_length (&dec->array_definitions)) {
		return HBC_TO_RESULT (r_strbuf_append (out, text));
	}
	RETURN_IF_ERROR (r_strbuf_append_n (out, text, header_length));
	RETURN_IF_ERROR (r_strbuf_append (out, R_STRBUF_SAFEGET (&dec->array_definitions)));
	RETURN_IF_ERROR (r_strbuf_append (out, "\n"));
	/* First uses are recorded in output order. Replace shared literals in a
	 * single pass so later statement positions stay valid during decompilation. */
	size_t pos = header_length;
	ArrayLiteralUse *use;
	R_VEC_FOREACH (&dec->first_array_uses, use) {
		if (use->shared) {
			RETURN_IF_ERROR (r_strbuf_append_n (out, text + pos, use->position - pos));
			RETURN_IF_ERROR (r_strbuf_appendf (out, ARRAY_LITERAL_NAME "()", use->offset, use->count));
			pos = use->position + use->length;
		}
	}
	return HBC_TO_RESULT (r_strbuf_append (out, text + pos));
}

/* Shared tail for the public decompile entry points: run one function
 *(single) or all of them, flush dec->output into out and cleanup dec. */
static Result decompile_emit(HermesDecompiler *dec, u32 func_count, u32 version, bool single, u32 fid, RStrBuf *out) {
	Result r = SUCCESS_RESULT ();
	size_t header_length = 0;
	if (single) {
		if (fid >= func_count) {
			r = ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Function ID out of range");
		} else {
			r = _hbc_decompile_function (dec, fid, NULL, -1, false, false, false);
		}
		if (r.code == RESULT_SUCCESS) {
			r = HBC_TO_RESULT (r_strbuf_append (&dec->output, "\n\n"));
		}
	} else {
		/* Tracking array to skip functions already decompiled as nested ones */
		dec->decompiled_functions = (bool *)calloc (func_count? func_count: 1, sizeof (bool));
		if (!dec->decompiled_functions) {
			r = ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate decompiled_functions tracker");
		}
		if (r.code == RESULT_SUCCESS && !dec->options.suppress_comments) {
			r = HBC_TO_RESULT (r_strbuf_appendf (&dec->output, "// Decompiled Hermes bytecode\n// Version: %u\n\n", version));
			header_length = r_strbuf_length (&dec->output);
		}
		for (u32 i = 0; r.code == RESULT_SUCCESS && i < func_count && !dec->output_truncated; i++) {
			if (dec->decompiled_functions[i]) {
				continue;
			}
			Result fr = _hbc_decompile_function (dec, i, NULL, -1, false, false, false);
			if (fr.code == RESULT_SUCCESS) {
				r = HBC_TO_RESULT (r_strbuf_append (&dec->output, "\n\n"));
			} else {
				/* A single function failing must not abort the whole
				 * bundle: emit a stub marker and keep decompiling the
				 * remaining functions. A genuine memory/IO failure on the
				 * append itself still terminates the run. */
				r = HBC_TO_RESULT (r_strbuf_appendf (&dec->output, "// Function %u: skipped (%s)\n\n", i, fr.error_message[0] != '\0'? fr.error_message: "unknown error"));
			}
		}
	}
	if (r.code == RESULT_SUCCESS) {
		r = flush_decompiled_output (dec, out, header_length);
	}
	_hbc_decompiler_cleanup (dec);
	return r;
}

Result _hbc_decompile_function_to_buffer(HBCReader *reader, u32 function_id, HBCDecompOptions options, RStrBuf *out) {
	if (!reader || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_decompile_function_to_buffer args");
	}
	HermesDecompiler dec;
	RETURN_IF_ERROR (_hbc_decompiler_init (&dec));
	dec.hbc_reader = reader;
	dec.options = options;
	dec.literal_policy = options.pretty_literals? LITERALS_PRETTY_ALWAYS: LITERALS_PRETTY_NEVER;
	return decompile_emit (&dec, reader->header.functionCount, reader->header.version, true, function_id, out);
}

Result _hbc_decompile_all_to_buffer(HBCReader *reader, HBCDecompOptions options, RStrBuf *out) {
	if (!reader || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for _hbc_decompile_all_to_buffer");
	}
	HermesDecompiler dec;
	RETURN_IF_ERROR (_hbc_decompiler_init (&dec));
	dec.hbc_reader = reader;
	dec.options = options;
	dec.literal_policy = options.pretty_literals? LITERALS_PRETTY_ALWAYS: LITERALS_PRETTY_NEVER;
	return decompile_emit (&dec, reader->header.functionCount, reader->header.version, false, 0, out);
}

Result _hbc_decompile_function_with_state(HBC *hbc, u32 function_id, HBCDecompOptions options, RStrBuf *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_decompile_function_with_state args");
	}
	HermesDecompiler dec;
	RETURN_IF_ERROR (_hbc_decompiler_init_with_state (&dec, hbc));
	dec.hbc_reader = &hbc->reader;
	dec.options = options;
	dec.literal_policy = options.pretty_literals? LITERALS_PRETTY_ALWAYS: LITERALS_PRETTY_NEVER;
	HBCHeader header;
	Result hres = hbc_get_header (hbc, &header);
	if (hres.code != RESULT_SUCCESS) {
		_hbc_decompiler_cleanup (&dec);
		return hres;
	}
	return decompile_emit (&dec, header.functionCount, header.version, true, function_id, out);
}

Result _hbc_decompile_all_with_state(HBC *hbc, HBCDecompOptions options, RStrBuf *out) {
	if (!hbc || !out) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for _hbc_decompile_all_with_state");
	}
	HermesDecompiler dec;
	RETURN_IF_ERROR (_hbc_decompiler_init_with_state (&dec, hbc));
	dec.hbc_reader = &hbc->reader;
	dec.options = options;
	dec.literal_policy = options.pretty_literals? LITERALS_PRETTY_ALWAYS: LITERALS_PRETTY_NEVER;
	HBCHeader header;
	Result res = hbc_get_header (hbc, &header);
	if (res.code != RESULT_SUCCESS) {
		_hbc_decompiler_cleanup (&dec);
		return res;
	}
	return decompile_emit (&dec, header.functionCount, header.version, false, 0, out);
}

static Result address_labels_add(AddressLabels **arr, u32 *count, u32 address, const char *label) {
	if (!arr || !count || !label) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "address_labels_add args");
	}
	for (u32 i = 0; i < *count; i++) {
		if ((*arr)[i].address != address) {
			continue;
		}
		char **nl = (char **)realloc ((*arr)[i].labels, ((*arr)[i].label_count + 1) * sizeof (char *));
		if (!nl) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom labels");
		}
		(*arr)[i].labels = nl;
		(*arr)[i].labels[(*arr)[i].label_count] = strdup (label);
		if (! (*arr)[i].labels[(*arr)[i].label_count]) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom strdup label");
		}
		(*arr)[i].label_count++;
		return SUCCESS_RESULT ();
	}

	AddressLabels *na = (AddressLabels *)realloc (*arr, ((*count) + 1) * sizeof (AddressLabels));
	if (!na) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom addrlabels");
	}
	*arr = na;
	(*arr)[*count].address = address;
	(*arr)[*count].labels = R_NEW0 (char *);
	(*arr)[*count].labels[0] = strdup (label);
	if (! (*arr)[*count].labels[0]) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom strdup label");
	}
	(*arr)[*count].label_count = 1;
	(*count)++;
	return SUCCESS_RESULT ();
}

static int basic_block_ptr_cmp(BasicBlock *const *a, const void *b) {
	return *a != (const BasicBlock *)b;
}

static void bbvec_push_unique(RVecBasicBlockPtr *vec, BasicBlock *bb) {
	if (!RVecBasicBlockPtr_find (vec, bb, basic_block_ptr_cmp)) {
		RVecBasicBlockPtr_push_back (vec, &bb);
	}
}

static bool token_needs_space(HbcTokenType prev, HbcTokenType cur) {
	if (cur == HBC_TOKEN_TYPE_LEFT_PARENTHESIS) {
		/* No space in calls like r1 (args) */
		return prev != HBC_TOKEN_TYPE_RIGHT_HAND_REG && prev != HBC_TOKEN_TYPE_LEFT_HAND_REG;
	}
	/* No space before other punctuation nor after '(' or '.' */
	if (cur == HBC_TOKEN_TYPE_RIGHT_PARENTHESIS || cur == HBC_TOKEN_TYPE_DOT_ACCESSOR) {
		return false;
	}
	return prev != HBC_TOKEN_TYPE_LEFT_PARENTHESIS && prev != HBC_TOKEN_TYPE_DOT_ACCESSOR;
}

Result _hbc_pass1_set_metadata(HermesDecompiler *state, DecompiledFunctionBody *function_body) {
	if (!state || !state->hbc_reader || !function_body || !function_body->function_object) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_pass1_set_metadata args");
	}

	HBCReader *reader = state->hbc_reader;
	FunctionHeader *fh = function_body->function_object;
	u32 func_sz = fh->bytecodeSizeInBytes;

	/* Function name - prefer flag name from r2 over embedded name */
	const char *name = NULL;
	char *flag_name = NULL;

	/* Try flag callback first (e.g., r2 flags) */
	if (state->options.flag_callback) {
		flag_name = state->options.flag_callback (state->options.flag_context, (u64)fh->offset);
		if (flag_name && *flag_name) {
			name = flag_name;
		}
	}

	/* Fall back to embedded function name */
	if (!name && reader->strings && fh->functionName < reader->header.stringCount) {
		name = reader->strings[fh->functionName];
	}
	if (!name || !*name) {
		name = "anonymous";
	}
	free (function_body->function_name);
	function_body->function_name = strdup (name);
	free (flag_name); /* Free the heap-allocated flag name */
	if (!function_body->function_name) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom function_name");
	}

	/* Exception handlers + try/catch metadata */
	function_body->exc_handlers = NULL;
	function_body->exc_handlers_count = 0;
	if (fh->hasExceptionHandler && reader->function_id_to_exc_handlers && function_body->function_id < reader->header.functionCount) {
		ExceptionHandlerList *eh = &reader->function_id_to_exc_handlers[function_body->function_id];
		function_body->exc_handlers = eh->handlers;
		function_body->exc_handlers_count = eh->count;
	}

	/* Allocate anchor maps indexed by address (0..func_sz) */
	u32 map_sz = func_sz + 1;
	function_body->jump_anchors = (ParsedInstruction **)calloc (map_sz, sizeof (ParsedInstruction *));
	function_body->ret_anchors = (ParsedInstruction **)calloc (map_sz, sizeof (ParsedInstruction *));
	function_body->throw_anchors = (ParsedInstruction **)calloc (map_sz, sizeof (ParsedInstruction *));
	if (!function_body->jump_anchors || !function_body->ret_anchors || !function_body->throw_anchors) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom anchors");
	}
	function_body->jump_anchors_count = map_sz;
	function_body->ret_anchors_count = map_sz;
	function_body->throw_anchors_count = map_sz;

	/* Record try/catch boundaries */
	for (u32 i = 0; i < function_body->exc_handlers_count; i++) {
		ExceptionHandlerInfo *h = &function_body->exc_handlers[i];
		char buf[64];
		snprintf (buf, sizeof (buf), "try_start_%u", i);
		RETURN_IF_ERROR (address_labels_add (&function_body->try_starts, &function_body->try_starts_count, h->start, buf));
		snprintf (buf, sizeof (buf), "try_end_%u", i);
		RETURN_IF_ERROR (address_labels_add (&function_body->try_ends, &function_body->try_ends_count, h->end, buf));
		snprintf (buf, sizeof (buf), "catch_target_%u", i);
		RETURN_IF_ERROR (address_labels_add (&function_body->catch_targets, &function_body->catch_targets_count, h->target, buf));
	}

	/* Scan instructions for anchors and jump targets */
	for (u32 i = 0; i < function_body->instructions.count; i++) {
		ParsedInstruction *ins = &function_body->instructions.instructions[i];
		if (!ins->inst) {
			continue;
		}
		u32 next = ins->next_pos;
		if (next <= func_sz) {
			if (_hbc_is_jump_instruction (ins->opcode) || ins->opcode == OP_SwitchImm) {
				function_body->jump_anchors[next] = ins;
			} else if (ins->opcode == OP_Ret) {
				function_body->ret_anchors[next] = ins;
			} else if (ins->opcode == OP_Throw) {
				function_body->throw_anchors[next] = ins;
			}
		}

		if (_hbc_is_jump_instruction (ins->opcode)) {
			RETURN_IF_ERROR (for_each_branch_target (ins, func_sz, false, add_target_to_jumplist, function_body));
		} else if (ins->opcode == OP_SwitchImm) {
			RETURN_IF_ERROR (for_each_branch_target (ins, func_sz, true, add_target_to_jumplist, function_body));
		}
	}

	/* Basic-block boundaries */
	U32Set boundaries = { 0 };
	RETURN_IF_ERROR (u32set_init (&boundaries, func_sz + 1));
	RETURN_IF_ERROR (u32set_add (&boundaries, 0));
	RETURN_IF_ERROR (u32set_add (&boundaries, func_sz));
	for (u32 i = 0; i < function_body->try_starts_count; i++) {
		RETURN_IF_ERROR (u32set_add (&boundaries, function_body->try_starts[i].address));
	}
	for (u32 i = 0; i < function_body->try_ends_count; i++) {
		RETURN_IF_ERROR (u32set_add (&boundaries, function_body->try_ends[i].address));
	}
	for (u32 i = 0; i < function_body->catch_targets_count; i++) {
		RETURN_IF_ERROR (u32set_add (&boundaries, function_body->catch_targets[i].address));
	}
	for (u32 i = 0; i < function_body->instructions.count; i++) {
		ParsedInstruction *ins = &function_body->instructions.instructions[i];
		u32 next = ins->next_pos;
		if (next <= func_sz && (function_body->jump_anchors[next] || function_body->ret_anchors[next] || function_body->throw_anchors[next])) {
			RETURN_IF_ERROR (u32set_add (&boundaries, next));
		}
	}
	u32 *target;
	R_VEC_FOREACH (&function_body->jump_targets, target) {
		if (*target <= func_sz) {
			RETURN_IF_ERROR (u32set_add (&boundaries, *target));
		}
	}

	u32 boundaries_count = (u32)RVecHBCU32_length (&boundaries.data);
	qsort (R_VEC_START_ITER (&boundaries.data), boundaries_count, sizeof (u32), cmp_u32);
	if (!boundaries_count || R_VEC_START_ITER (&boundaries.data)[0] != 0) {
		u32set_free (&boundaries);
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "invalid boundaries");
	}

	/* Create basic blocks from boundaries and link fallthrough */
	bool may_have_fallen_through = false;
	BasicBlock *prev = NULL;
	for (u32 i = 1; i < boundaries_count; i++) {
		u32 start = R_VEC_START_ITER (&boundaries.data)[i - 1];
		u32 end = R_VEC_START_ITER (&boundaries.data)[i];
		if (start == end) {
			continue;
		}
		RETURN_IF_ERROR (_hbc_create_basic_block (function_body, start, end));
		BasicBlock **bbp = RVecBasicBlockPtr_last (&function_body->basic_blocks);
		BasicBlock *bb = *bbp;

		if (may_have_fallen_through && prev) {
			RVecBasicBlockPtr_push_back (&bb->parent_nodes, &prev);
			RVecBasicBlockPtr_push_back (&prev->child_nodes, &bb);
		}

		may_have_fallen_through = true;
		if (end <= func_sz && function_body->ret_anchors[end]) {
			may_have_fallen_through = false;
			bb->anchor_instruction = function_body->ret_anchors[end];
			bb->is_unconditional_return_end = true;
		} else if (end <= func_sz && function_body->throw_anchors[end]) {
			may_have_fallen_through = false;
			bb->anchor_instruction = function_body->throw_anchors[end];
			bb->is_unconditional_throw_anchor = true;
		} else if (end <= func_sz && function_body->jump_anchors[end]) {
			ParsedInstruction *op = function_body->jump_anchors[end];
			bb->anchor_instruction = op;
			u8 opcd = op->opcode;
			/* Collect targets for this anchor */
			U32Set tset = { 0 };
			RETURN_IF_ERROR (u32set_init (&tset, func_sz + 1));
			Result tres = for_each_branch_target (op, func_sz, false, add_target_to_set, &tset);
			if (tres.code != RESULT_SUCCESS) {
				u32set_free (&tset);
				u32set_free (&boundaries);
				return tres;
			}
			u32 tset_count = (u32)RVecHBCU32_length (&tset.data);
			qsort (R_VEC_START_ITER (&tset.data), tset_count, sizeof (u32), cmp_u32);
			if (tset_count) {
				for (u32 j = 0; j < tset_count; j++) {
					RVecHBCU32_push_back (&bb->jump_targets, RVecHBCU32_at (&tset.data, j));
				}
			}
			u32set_free (&tset);

			if (opcd == OP_Jmp || opcd == OP_JmpLong) {
				may_have_fallen_through = false;
				bb->is_unconditional_jump_anchor = true;
			} else if (opcd == OP_SwitchImm) {
				may_have_fallen_through = false;
				bb->is_switch_action_anchor = true;
			} else if (opcd == OP_SaveGenerator || opcd == OP_SaveGeneratorLong) {
				may_have_fallen_through = true;
				bb->is_yield_action_anchor = true;
			} else {
				may_have_fallen_through = true;
				bb->is_conditional_jump_anchor = true;
			}
		}

		prev = bb;
	}

	/* Link explicit jump/switch edges */
	BasicBlock **bbp;
	R_VEC_FOREACH (&function_body->basic_blocks, bbp) {
		BasicBlock *bb = *bbp;
		u32 *target;
		R_VEC_FOREACH (&bb->jump_targets, target) {
			u32 tgt = *target;
			BasicBlock *child = find_block_by_start (function_body, tgt);
			if (!child) {
				continue;
			}
			bbvec_push_unique (&bb->child_nodes, child);
			bbvec_push_unique (&child->parent_nodes, bb);
		}
		/* Error-handling edges */
		for (u32 h = 0; h < function_body->exc_handlers_count; h++) {
			ExceptionHandlerInfo *eh = &function_body->exc_handlers[h];
			bool overlaps = ((bb->start_address <= eh->start && eh->start < bb->end_address) ||
				(bb->start_address < eh->end && eh->end <= bb->end_address));
			if (!overlaps) {
				continue;
			}
			BasicBlock *handler_bb = find_block_by_start (function_body, eh->target);
			if (!handler_bb) {
				continue;
			}
			bbvec_push_unique (&bb->error_handling_child_nodes, handler_bb);
			bbvec_push_unique (&handler_bb->error_handling_parent_nodes, bb);
		}
	}

	u32set_free (&boundaries);
	return SUCCESS_RESULT ();
}

Result _hbc_pass2_transform_code(HermesDecompiler *state, DecompiledFunctionBody *function_body) {
	if (!state || !function_body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_pass2_transform_code args");
	}
	int ast_budget = state->options.max_ast_statements;
	for (u32 i = 0; i < function_body->instructions.count; i++) {
		/* AST-size cap: bail mid-build so pass3/4 and output stay cheap. */
		if (ast_budget > 0 && (u32)RVecHbcTokenString_length (&function_body->statements) >= (u32)ast_budget) {
			state->output_truncated = true;
			break;
		}
		ParsedInstruction *ins = &function_body->instructions.instructions[i];
		if (!ins->inst) {
			continue;
		}
		HbcTokenString ts;
		Result tr = _hbc_translate_instruction_to_tokens (ins, &ts, state->literal_policy, state->options.suppress_comments);
		if (tr.code != RESULT_SUCCESS) {
			_hbc_token_string_cleanup (&ts);
			return tr;
		}
		RVecHbcTokenString_push_back (&function_body->statements, &ts);
	}
	return SUCCESS_RESULT ();
}

Result _hbc_pass3_parse_forin_loops(HermesDecompiler *state, DecompiledFunctionBody *function_body) {
	(void)state;
	if (!function_body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_pass3_parse_forin_loops args");
	}
	/* Recreate simple for..in structures (non-nested case) */
	HbcTokenString *line;
	R_VEC_FOREACH (&function_body->statements, line) {
		size_t i = (size_t) (line - R_VEC_START_ITER (&function_body->statements));
		if (!line->head || line->head->type != HBC_TOKEN_TYPE_FOR_IN_LOOP_INIT) {
			continue;
		}
		u32 other = 0;
		bool found = false;
		for (HbcTokenString *jt = R_VEC_START_ITER (&function_body->statements); jt != R_VEC_END_ITER (&function_body->statements); jt++) {
			size_t j = (size_t) (jt - R_VEC_START_ITER (&function_body->statements));
			if (j < i) {
				continue;
			}
			if (jt->head && jt->head->type == HBC_TOKEN_TYPE_FOR_IN_LOOP_NEXT_ITER) {
				other = j;
				found = true;
				break;
			}
		}
		if (!found || other + 1 >= (u32)RVecHbcTokenString_length (&function_body->statements) || i + 2 >= (u32)RVecHbcTokenString_length (&function_body->statements)) {
			continue;
		}
		HbcTokenString *j1 = RVecHbcTokenString_at (&function_body->statements, i + 1);
		HbcTokenString *j2 = RVecHbcTokenString_at (&function_body->statements, other + 1);
		if (!j1->head || !j2->head) {
			continue;
		}
		if (j1->head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION || j2->head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) {
			continue; /* nested/weird cases not handled yet */
		}
		ParsedInstruction *begin_ins = RVecHbcTokenString_at (&function_body->statements, i + 2)->assembly;
		if (!begin_ins) {
			continue;
		}
		u32 begin_address = begin_ins->original_pos;
		u32 end_address = ((HbcJumpNotConditionToken *)j2->head)->target_address;
		if (end_address <= begin_address) {
			continue;
		}

		NestedFrame frame = nested_frame (begin_address, end_address);
		RVecNestedFrame_push_back (&function_body->nested_frames, &frame);

		HbcForInLoopInitToken *fili = (HbcForInLoopInitToken *)line->head;
		HbcForInLoopNextIterToken *filni = (HbcForInLoopNextIterToken *)RVecHbcTokenString_at (&function_body->statements, other)->head;
		if (!filni || RVecHbcTokenString_at (&function_body->statements, other)->head->type != HBC_TOKEN_TYPE_FOR_IN_LOOP_NEXT_ITER) {
			continue;
		}
		int next_value_register = filni->next_value_register;
		int obj_register = fili->obj_register;

		/* Replace GetPNameList line with a `for (<next> in <obj>)` header */
		RETURN_IF_ERROR (token_string_clear_tokens (line));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_raw ("for")));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_left_parenthesis ()));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_left_hand_reg (next_value_register)));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_raw ("in")));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_right_hand_reg (obj_register)));
		RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_right_parenthesis ()));

		/* Silence the loop plumbing instructions */
		RETURN_IF_ERROR (token_string_clear_tokens (j1));
		RETURN_IF_ERROR (token_string_clear_tokens (RVecHbcTokenString_at (&function_body->statements, other)));
		RETURN_IF_ERROR (token_string_clear_tokens (j2));

		/* The loop top is a `continue` target (no label, jumps render as
		 * continue); silence the unconditional back-edge so the body reads as
		 * a plain loop. */
		RVecHBCU32_push_back (&function_body->forin_continue_targets, &begin_address);
		u32 back_edge = UINT32_MAX;
		for (HbcTokenString *st = R_VEC_START_ITER (&function_body->statements); st != R_VEC_END_ITER (&function_body->statements); st++) {
			size_t k = (size_t) (st - R_VEC_START_ITER (&function_body->statements));
			if (k <= i) {
				continue;
			}
			if (!st->head || !st->assembly) {
				continue;
			}
			u32 pos = st->assembly->original_pos;
			if (pos < begin_address || pos >= end_address) {
				continue;
			}
			if ((st->head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || st->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
				jump_is_unconditional (st->head) && jump_target_of (st->head) == begin_address) {
				back_edge = k;
			}
		}
		if (back_edge != UINT32_MAX) {
			RETURN_IF_ERROR (token_string_clear_tokens (RVecHbcTokenString_at (&function_body->statements, back_edge)));
		}
	}
	return SUCCESS_RESULT ();
}

Result _hbc_pass4_name_closure_vars(HermesDecompiler *state, DecompiledFunctionBody *function_body) {
	(void)state;
	if (!function_body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_pass4_name_closure_vars args");
	}
	Environment *parent_environment = function_body->parent_environment;

	HbcTokenString *line;
	R_VEC_FOREACH (&function_body->statements, line) {
		for (HbcToken *tok = line->head; tok; tok = tok->next) {
			if (tok->type == HBC_TOKEN_TYPE_NEW_ENVIRONMENT) {
				HbcNewEnvironmentToken *t = (HbcNewEnvironmentToken *)tok;
				Environment *env = env_new (function_body, parent_environment);
				RETURN_IF_ERROR (envmap_set (function_body, t->reg_num, env));
				RETURN_IF_ERROR (token_string_clear_tokens (line));
				break;
			} else if (tok->type == HBC_TOKEN_TYPE_NEW_INNER_ENVIRONMENT) {
				HbcNewInnerEnvironmentToken *t = (HbcNewInnerEnvironmentToken *)tok;
				Environment *outer = envmap_get (function_body, t->parent_register);
				if (!outer) {
					continue;
				}
				Environment *env = env_new (function_body, outer);
				RETURN_IF_ERROR (envmap_set (function_body, t->dest_register, env));
			} else if (tok->type == HBC_TOKEN_TYPE_GET_ENVIRONMENT) {
				HbcGetEnvironmentToken *t = (HbcGetEnvironmentToken *)tok;
				Environment *env = parent_environment;
				for (int n = 0; env && n < t->nesting_level; n++) {
					env = env->parent_environment;
				}
				if (!env) {
					/* Standalone decompilation: the real parent chain is
					 * unknown. Stand in a synthetic captured-scope env so the
					 * slot accesses still get consistent names. */
					env = env_for_captured_level (function_body, t->nesting_level);
				}
				RETURN_IF_ERROR (envmap_set (function_body, t->reg_num, env));
				RETURN_IF_ERROR (token_string_clear_tokens (line));
				break;
			} else if (tok->type == HBC_TOKEN_TYPE_FUNCTION_TABLE_INDEX) {
				HbcFunctionTableIndexToken *t = (HbcFunctionTableIndexToken *)tok;
				t->state = state;
				if (t->environment_id >= 0) {
					Environment *env = envmap_get (function_body, t->environment_id);
					if (env) {
						t->parent_environment = env;
					}
				}
			} else if (tok->type == HBC_TOKEN_TYPE_STORE_TO_ENVIRONMENT) {
				HbcStoreToEnvironmentToken *t = (HbcStoreToEnvironmentToken *)tok;
				int value_register = t->value_register;
				Environment *env = envmap_get (function_body, t->env_register);
				if (!env) {
					continue;
				}
				const char *existing;
				bool first;
				RETURN_IF_ERROR (env_slot_resolve (env, t->slot_index, &existing, &first));
				if (!existing) {
					continue;
				}
				RETURN_IF_ERROR (token_string_clear_tokens (line));
				/* Only the function's own created env declares new vars; a write
				 * to a captured parent scope is a plain assignment. */
				if (first && env->captured_level < 0) {
					RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_raw ("var")));
				}
				RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_raw (existing)));
				RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_assignment ()));
				RETURN_IF_ERROR (_hbc_token_string_add_token (line, hbc_token_new_right_hand_reg (value_register)));
				break;
			} else if (tok->type == HBC_TOKEN_TYPE_LOAD_FROM_ENVIRONMENT) {
				HbcLoadFromEnvironmentToken *t = (HbcLoadFromEnvironmentToken *)tok;
				Environment *env = envmap_get (function_body, t->reg_num);
				if (!env) {
					continue;
				}
				const char *existing;
				RETURN_IF_ERROR (env_slot_resolve (env, t->slot_index, &existing, NULL));
				if (!existing) {
					continue;
				}
				/* Replace this token with the resolved variable name */
				HbcRawToken *rt = (HbcRawToken *)hbc_token_new_raw (existing);
				if (!rt) {
					return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom token");
				}
				HbcToken *next = tok->next;
				HbcToken *prev = NULL;
				for (HbcToken *it = line->head; it && it != tok; it = it->next) {
					prev = it;
				}
				if (prev) {
					prev->next = (HbcToken *)rt;
				} else {
					line->head = (HbcToken *)rt;
				}
				((HbcToken *)rt)->next = next;
				if (line->tail == tok) {
					line->tail = (HbcToken *)rt;
				}
				_hbc_token_free (tok);
				break;
			}
		}
	}
	return SUCCESS_RESULT ();
}

/* Dead Code Elimination (DCE): Identify statements with assignments to registers
 * that are never read. Returns a boolean array where dce[i] = true means statement i
 * can be eliminated.
 */
static Result identify_dead_assignments(DecompiledFunctionBody *function_body, bool **dce_out) {
	if (!function_body || (u32)RVecHbcTokenString_length (&function_body->statements) == 0) {
		*dce_out = NULL;
		return SUCCESS_RESULT ();
	}

	bool *dce = (bool *)calloc ((u32)RVecHbcTokenString_length (&function_body->statements), sizeof (bool));
	if (!dce) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom dce");
	}

	/* Track which registers are read/written */
	bool *register_read_after = R_NEWS0 (bool, 256);

	/* Scan statements in reverse to find register usage */
	size_t si = RVecHbcTokenString_length (&function_body->statements);
	HbcTokenString *st;
	R_VEC_FOREACH_PREV (&function_body->statements, st) {
		si--;
		if (!st->head) {
			continue;
		}

		/* Detect if this is a pure assignment: starts with left-hand register token */
		bool is_assignment = (st->head->type == HBC_TOKEN_TYPE_LEFT_HAND_REG);
		int written_reg_num = -1;

		bool has_call = false;
		bool has_jump = false;
		for (HbcToken *tok = st->head; tok; tok = tok->next) {
			if (tok->type == HBC_TOKEN_TYPE_LEFT_PARENTHESIS) {
				has_call = true;
			}
			if (tok->type == HBC_TOKEN_TYPE_JUMP_CONDITION || tok->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) {
				has_jump = true;
			}
		}

		if (has_jump) {
			for (int r = 0; r < 256; r++) {
				register_read_after[r] = true;
			}
		}

		if (is_assignment) {
			HbcLeftHandRegToken *lhr = (HbcLeftHandRegToken *)st->head;
			written_reg_num = lhr->reg_num;

			/* Mark as dead if it writes a register never read after this point */
			/* BUT never eliminate function calls - they may have side effects */
			if (written_reg_num >= 0 && written_reg_num < 256) {
				if (!register_read_after[written_reg_num] && !has_call) {
					dce[si] = true;
				}
				/* Now mark this register as written (no longer readable after) */
				register_read_after[written_reg_num] = false;
			}
		}

		/* Mark all registers read in this statement */
		for (HbcToken *tok = st->head; tok; tok = tok->next) {
			if (tok->type == HBC_TOKEN_TYPE_RIGHT_HAND_REG) {
				HbcRightHandRegToken *rhr = (HbcRightHandRegToken *)tok;
				if (rhr->reg_num >= 0 && rhr->reg_num < 256) {
					register_read_after[rhr->reg_num] = true;
				}
			}
		}
	}

	free (register_read_after);
	*dce_out = dce;
	return SUCCESS_RESULT ();
}

/* True when a conditional-jump statement is unconditional (its condition is the
 * literal `true`/`false`, i.e. a plain goto). */
static bool jump_is_unconditional(const HbcToken *head) {
	if (!head->next || head->next->type != HBC_TOKEN_TYPE_RAW || head->next->next) {
		return false;
	}
	const HbcRawToken *rt = (const HbcRawToken *)head->next;
	return rt->text && (!strcmp (rt->text, "true") || !strcmp (rt->text, "false"));
}

static u32 jump_target_of(const HbcToken *head) {
	if (head->type == HBC_TOKEN_TYPE_JUMP_CONDITION) {
		return ((const HbcJumpConditionToken *)head)->target_address;
	}
	return ((const HbcJumpNotConditionToken *)head)->target_address;
}

typedef struct {
	u32 try_start;
	u32 try_end;
	u32 catch_start;
	u32 catch_end;
	int catch_reg;
	bool catch_open;
} StructuredCatch;

/* Extent of the catch region starting at `catch_start`: walk surviving
 * statements in address order, following fall-through and forward branches, and
 * close the region at the first address that control can no longer reach within
 * it (after a terminator and with no pending forward edge). Returns func_sz when
 * the catch runs to the end of the function. */
static u32 catch_region_end(DecompiledFunctionBody *fb, const bool *dce, u32 catch_start, u32 func_sz) {
	u32 reach = catch_start;
	bool prev_terminal = false;
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		if (!st->head || !st->assembly) {
			continue;
		}
		u32 pos = st->assembly->original_pos;
		if (pos < catch_start) {
			continue;
		}
		if (pos >= reach && prev_terminal) {
			return pos;
		}
		ParsedInstruction *a = st->assembly;
		if (a->next_pos > reach && a->next_pos <= func_sz) {
			reach = a->next_pos;
		}
		bool uncond = false;
		if (st->head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || st->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) {
			u32 t = jump_target_of (st->head);
			if (t > reach && t <= func_sz) {
				reach = t;
			}
			uncond = jump_is_unconditional (st->head);
		} else if (a->opcode == OP_SwitchImm) {
			for (u32 k = 0; k < a->switch_jump_table_size; k++) {
				if (a->switch_jump_table[k] > reach && a->switch_jump_table[k] <= func_sz) {
					reach = a->switch_jump_table[k];
				}
			}
		}
		prev_terminal = uncond || a->opcode == OP_Ret || a->opcode == OP_Throw;
	}
	return func_sz;
}

static Result build_structured_catches(DecompiledFunctionBody *fb, const bool *dce, u32 func_sz, StructuredCatch **out, u32 *out_count) {
	*out = NULL;
	*out_count = 0;
	if (!fb->exc_handlers_count) {
		return SUCCESS_RESULT ();
	}
	StructuredCatch *plans = (StructuredCatch *)calloc (fb->exc_handlers_count, sizeof (StructuredCatch));
	if (!plans) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom structured catches");
	}
	/* Group handlers by catch target: multiple protected regions can share one
	 * catch handler. Each group becomes one try/catch whose try spans the union
	 * of its regions. */
	u32 ng = 0;
	for (u32 i = 0; i < fb->exc_handlers_count; i++) {
		ExceptionHandlerInfo *h = &fb->exc_handlers[i];
		StructuredCatch *g = NULL;
		for (u32 k = 0; k < ng; k++) {
			if (plans[k].catch_start == h->target) {
				g = &plans[k];
				break;
			}
		}
		if (g) {
			if (h->start < g->try_start) {
				g->try_start = h->start;
			}
			if (h->end > g->try_end) {
				g->try_end = h->end;
			}
		} else {
			plans[ng++] = (StructuredCatch){ h->start, h->end, h->target, UINT32_MAX, -1, false };
		}
	}
	/* Resolve each group: catch register, a surviving try-start statement, and
	 * the catch-body end (skip-jump target, else the catch region extent). An
	 * invalid group is flagged with catch_reg = -1. */
	for (u32 g = 0; g < ng; g++) {
		StructuredCatch *p = &plans[g];
		bool has_try_start = false;
		for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
			size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
			if (dce && dce[si]) {
				continue;
			}
			HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
			if (!st->head || !st->assembly) {
				continue;
			}
			u32 pos = st->assembly->original_pos;
			if (pos == p->try_start) {
				has_try_start = true;
			} else if (pos == p->catch_start && st->head->type == HBC_TOKEN_TYPE_CATCH_BLOCK_START) {
				p->catch_reg = ((HbcCatchBlockStartToken *)st->head)->arg_register;
			} else if (pos == p->try_end &&
				(st->head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || st->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
				jump_is_unconditional (st->head)) {
				p->catch_end = jump_target_of (st->head);
			}
		}
		if (p->catch_end == UINT32_MAX && has_try_start && p->catch_reg >= 0 && p->catch_start < func_sz) {
			p->catch_end = catch_region_end (fb, dce, p->catch_start, func_sz);
		}
		if (!has_try_start || p->catch_reg < 0 || p->catch_end <= p->catch_start || p->catch_end > func_sz) {
			p->catch_reg = -1;
		}
	}
	/* Nested/overlapping catches need ordered frame open/close we do not yet
	 * emit. Greedily keep each valid group whose full [try_start, catch_end)
	 * span is disjoint from every already-kept one; the rest stay bare. */
	for (u32 g = 0; g < ng; g++) {
		if (plans[g].catch_reg < 0) {
			continue;
		}
		bool overlaps = false;
		for (u32 k = 0; k < *out_count && !overlaps; k++) {
			overlaps = ! (plans[g].catch_end <= plans[k].try_start || plans[k].catch_end <= plans[g].try_start);
		}
		if (!overlaps) {
			plans[(*out_count)++] = plans[g];
		}
	}
	if (!*out_count) {
		free (plans);
		return SUCCESS_RESULT ();
	}
	*out = plans;
	return SUCCESS_RESULT ();
}

static StructuredCatch *structured_catch_at(StructuredCatch *plans, u32 count, u32 pos, char kind) {
	for (u32 i = 0; i < count; i++) {
		if ((kind == 's' && plans[i].try_start == pos) ||
			(kind == 'e' && plans[i].try_end == pos) ||
			(kind == 'c' && plans[i].catch_start == pos) ||
			(kind == 'm' && plans[i].catch_open && plans[i].catch_end == pos)) {
			return &plans[i];
		}
	}
	return NULL;
}

static bool raw_token_is(const HbcToken *tok, const char *text) {
	if (!tok || tok->type != HBC_TOKEN_TYPE_RAW) {
		return false;
	}
	const HbcRawToken *rt = (const HbcRawToken *)tok;
	return rt->text && !strcmp (rt->text, text);
}

/* Negated form of a JS comparison operator, or NULL when not invertible. */
static const char *negate_cmp_op(const char *op) {
	static const char *const pairs[][2] = {
		{ "===", "!==" },
		{ "!==", "===" },
		{ "==", "!=" },
		{ "!=", "==" },
		{ "<", ">=" },
		{ ">=", "<" },
		{ "<=", ">" },
		{ ">", "<=" },
};
	if (op) {
		for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++) {
			if (!strcmp (op, pairs[i][0])) {
				return pairs[i][1];
			}
		}
	}
	return NULL;
}

/* Render a jump condition, folding the requested negation into the expression
 * so a comparison flips its operator (`a === b` <-> `a !== b`) and a plain term
 * negates with `!` — no `! (a === b)` double-negative artifacts. The condition
 * tokens are one of: `t`, `! t`, `a op b`, or `! ( a op b )`. */
static Result append_condition_tokens(RStrBuf *out, HbcToken *cond, bool invert) {
	HbcToken *c = cond;
	bool neg = raw_token_is (c, "!") && c->next;
	if (neg) {
		c = c->next;
	}
	bool had_paren = c && c->type == HBC_TOKEN_TYPE_LEFT_PARENTHESIS;
	HbcToken *inner = had_paren? c->next: c;

	/* Locate a comparison operator among the inner tokens. */
	HbcToken *op_tok = NULL;
	for (HbcToken *t = inner; t && t->type != HBC_TOKEN_TYPE_RIGHT_PARENTHESIS; t = t->next) {
		if (t->type == HBC_TOKEN_TYPE_RAW && negate_cmp_op (((HbcRawToken *)t)->text)) {
			op_tok = t;
			break;
		}
	}
	const bool effective_neg = invert ^ neg;

	if (op_tok) {
		const char *op_text = ((HbcRawToken *)op_tok)->text;
		const char *use_op = effective_neg? negate_cmp_op (op_text): op_text;
		for (HbcToken *t = inner; t && t != op_tok; t = t->next) {
			RETURN_IF_ERROR (_hbc_token_to_string (t, out));
		}
		RETURN_IF_ERROR (r_strbuf_append (out, use_op));
		for (HbcToken *t = op_tok->next; t && t->type != HBC_TOKEN_TYPE_RIGHT_PARENTHESIS; t = t->next) {
			RETURN_IF_ERROR (_hbc_token_to_string (t, out));
		}
		return SUCCESS_RESULT ();
	}

	/* Single boolean term: negate with a bare `!` (wrap only if multi-token). */
	bool multi = inner && inner->next && inner->next->type != HBC_TOKEN_TYPE_RIGHT_PARENTHESIS;
	if (effective_neg) {
		RETURN_IF_ERROR (r_strbuf_append (out, multi? "!(": "!"));
	}
	for (HbcToken *t = inner; t && t->type != HBC_TOKEN_TYPE_RIGHT_PARENTHESIS; t = t->next) {
		RETURN_IF_ERROR (_hbc_token_to_string (t, out));
	}
	if (effective_neg && multi) {
		RETURN_IF_ERROR (r_strbuf_append (out, ")"));
	}
	return SUCCESS_RESULT ();
}

static Result emit_array_literal(HermesDecompiler *state, RStrBuf *out, const HbcArrayLiteralToken *array) {
	u64 key = ((u64)array->count << 32) | array->offset;
	u64 index = state->array_uses? ht_uu_find (state->array_uses, key, NULL): 0;
	if (index) {
		ArrayLiteralUse *first = RVecArrayLiteralUse_at (&state->first_array_uses, index - 1);
		if (!first->shared) {
			/* A factory preserves the fresh array allocation at each use. */
			char name[sizeof ("$hbc_array_00000000_4294967295")];
			int name_length = snprintf (name, sizeof (name), ARRAY_LITERAL_NAME, first->offset, first->count);
			RStrBuf *defs = &state->array_definitions;
			size_t start = r_strbuf_length (defs);
			if (!r_strbuf_appendf (defs, "const %s = () => ", name) ||
				!r_strbuf_append_n (defs, R_STRBUF_SAFEGET (out) + first->position, first->length) ||
				!r_strbuf_append (defs, ";\n")) {
				defs->len = start;
				r_strbuf_get (defs)[start] = '\0';
				return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "shared array definition");
			}
			first->shared = true;
			state->replaced_array_bytes += first->length - (size_t)name_length - 2; /* () */
		}
		return HBC_TO_RESULT (r_strbuf_appendf (out, ARRAY_LITERAL_NAME "()", array->offset, array->count));
	}

	size_t start = r_strbuf_length (out);
	RETURN_IF_ERROR (_hbc_format_array_literal (state->hbc_reader, array->count, array->offset, out, state->literal_policy, state->options.suppress_comments));
	size_t length = r_strbuf_length (out) - start;
	/* Keep small literals inline. Measure text size to catch arrays with long
	 * string entries. Single-function output stays self-contained. */
	if (!state->decompiled_functions || length < ARRAY_LITERAL_MIN_POOL_BYTES) {
		return SUCCESS_RESULT ();
	}
	if (!state->array_uses) {
		state->array_uses = ht_uu_new0 ();
		if (!state->array_uses) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "shared array lookup");
		}
	}
	ArrayLiteralUse *first = RVecArrayLiteralUse_emplace_back (&state->first_array_uses);
	if (!first) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "shared array use");
	}
	*first = (ArrayLiteralUse){ .position = start, .length = length, .offset = array->offset, .count = array->count };
	return HBC_TO_RESULT (ht_uu_insert (state->array_uses, key, RVecArrayLiteralUse_length (&state->first_array_uses)));
}

/* Emit one token, preceded by a space when the token pair requires it */
static Result append_token_spaced(HermesDecompiler *state, RStrBuf *out, HbcToken *t, bool first, HbcTokenType prev) {
	bool needs_space = !first && token_needs_space (prev, t->type);
	/* Don't double up: many raw tokens already carry their own padding (`(`,
	 * `, `, or operator patterns like ` >>> `), so skip the inserted space when
	 * the previous output ends in ` (`/space or this token starts with one. */
	int out_len = r_strbuf_length (out);
	char *out_text = r_strbuf_get (out);
	if (needs_space && out_text && out_len > 0) {
		char last = out_text[out_len - 1];
		if (last == '(' || last == ' ') {
			needs_space = false;
		}
	}
	if (needs_space && t->type == HBC_TOKEN_TYPE_RAW) {
		const HbcRawToken *rt = (const HbcRawToken *)t;
		if (rt->text && (rt->text[0] == ',' || rt->text[0] == ';' || rt->text[0] == ')' || rt->text[0] == ' ')) {
			needs_space = false;
		}
	}
	if (needs_space) {
		RETURN_IF_ERROR (r_strbuf_appendf (out, "%c", ' '));
	}
	if (t->type == HBC_TOKEN_TYPE_ARRAY_LITERAL) {
		return emit_array_literal (state, out, (HbcArrayLiteralToken *)t);
	}
	return _hbc_token_to_string (t, out);
}

static Result append_plain_tokens(HermesDecompiler *state, RStrBuf *out, HbcToken *tok) {
	HbcTokenType prev_type = (HbcTokenType) (-1);
	for (HbcToken *t = tok; t; t = t->next) {
		RETURN_IF_ERROR (append_token_spaced (state, out, t, t == tok, prev_type));
		prev_type = t->type;
	}
	return SUCCESS_RESULT ();
}

/* Decide whether a closure reference gets inlined as a function expression.
 * inline_threshold: negative = never inline, 0 = no limit, >0 = max bytes */
static bool should_inline_closure(const HermesDecompiler *state, const HbcFunctionTableIndexToken *fti) {
	if (!state->options.inline_closures || state->options.inline_threshold < 0) {
		return false;
	}
	if (!state->hbc_reader || fti->function_id >= state->hbc_reader->header.functionCount) {
		return false;
	}
	int threshold = state->options.inline_threshold;
	if (threshold > 0 && state->hbc_reader->function_headers[fti->function_id].bytecodeSizeInBytes > (u32)threshold) {
		return false;
	}
	/* Bound recursive expansion: a module-registry function would otherwise
	 * inline the whole closure graph (hundreds of levels deep). */
	if (state->options.inline_max_depth > 0 && state->inline_depth >= state->options.inline_max_depth) {
		return false;
	}
	return ! (state->function_in_progress && state->function_in_progress[fti->function_id]);
}

static Result labels_add_target(U32Set *labels, u32 target, u32 func_sz, u32 *end_label_addr) {
	if (target >= func_sz) {
		*end_label_addr = func_sz;
		return SUCCESS_RESULT ();
	}
	return u32set_add (labels, target);
}

static Result collect_labels(DecompiledFunctionBody *fb, const bool *dce, u32 func_sz, U32Set *labels, u32 *end_label_addr) {
	*end_label_addr = UINT32_MAX;
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		ParsedInstruction *asm_ref = st->assembly;
		if (!st->head) {
			continue;
		}
		if (asm_ref && st->head->type == HBC_TOKEN_TYPE_CATCH_BLOCK_START) {
			RETURN_IF_ERROR (labels_add_target (labels, asm_ref->original_pos, func_sz, end_label_addr));
		}
		if (asm_ref && asm_ref->opcode == OP_SwitchImm) {
			for (u32 k = 0; k < asm_ref->switch_jump_table_size; k++) {
				RETURN_IF_ERROR (labels_add_target (labels, asm_ref->switch_jump_table[k], func_sz, end_label_addr));
			}
			for (int j = 0; asm_ref->inst && j < 6; j++) {
				if (_hbc_operand_is_addr (asm_ref->inst, j)) {
					RETURN_IF_ERROR (labels_add_target (labels, _hbc_compute_target_address (asm_ref, j), func_sz, end_label_addr));
				}
			}
		}
		if (asm_ref && (asm_ref->opcode == OP_SaveGenerator || asm_ref->opcode == OP_SaveGeneratorLong)) {
			RETURN_IF_ERROR (labels_add_target (labels, _hbc_compute_target_address (asm_ref, 0), func_sz, end_label_addr));
		}
		HbcToken *head = st->head;
		if (head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) {
			u32 tgt = jump_target_of (head);
			/* for-in loop tops get no label: those jumps become `continue`. */
			if (!forin_is_continue_target (fb, tgt)) {
				RETURN_IF_ERROR (labels_add_target (labels, tgt, func_sz, end_label_addr));
			}
		}
	}
	return SUCCESS_RESULT ();
}

/* First surviving (non-DCE) statement position at or after `addr`, or
 * UINT32_MAX if none. Mirrors where a goto label would land for `addr`. */
static u32 dowhile_snap_target(const DecompiledFunctionBody *fb, const bool *dce, u32 addr) {
	u32 best = UINT32_MAX;
	for (HbcTokenString *q_iter = R_VEC_START_ITER (&fb->statements); q_iter != R_VEC_END_ITER (&fb->statements); q_iter++) {
		size_t q = (size_t) (q_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[q]) {
			continue;
		}
		const HbcTokenString *qs = RVecHbcTokenString_at (&fb->statements, q);
		if (qs->assembly && qs->assembly->original_pos >= addr && qs->assembly->original_pos < best) {
			best = qs->assembly->original_pos;
		}
	}
	return best;
}

/* Detect do-while loops: a backward conditional jump `if (cond) goto T` (T<pos)
 * is a loop back-edge. The loop top is the first surviving statement at or after
 * T (the raw target may be a dead assignment); it becomes a `do {` and continue
 * target, and the largest-position back-edge per top closes the loop. for-in
 * tops are already handled, so they are skipped. */
static Result detect_dowhile_loops(DecompiledFunctionBody *fb, const bool *dce) {
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		if (!st->head || !st->assembly) {
			continue;
		}
		HbcToken *head = st->head;
		if ((head->type != HBC_TOKEN_TYPE_JUMP_CONDITION && head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) || jump_is_unconditional (head)) {
			continue;
		}
		u32 pos = st->assembly->original_pos;
		u32 raw_target = jump_target_of (head);
		if (raw_target >= pos || forin_is_continue_target (fb, raw_target)) {
			continue;
		}
		u32 top = dowhile_snap_target (fb, dce, raw_target);
		if (top == UINT32_MAX || top >= pos) {
			continue;
		}
		bool found = false;
		DowhileLoop *loop;
		R_VEC_FOREACH (&fb->dowhile_loops, loop) {
			if (loop->top == top) {
				if (pos > loop->back_edge) {
					loop->back_edge = pos;
				}
				found = true;
				break;
			}
		}
		if (!found) {
			DowhileLoop loop = dowhile_loop (top, pos);
			RVecDowhileLoop_push_back (&fb->dowhile_loops, &loop);
			RVecHBCU32_push_back (&fb->forin_continue_targets, &top);
		}
		/* mid-body `goto raw_target` continues still target the dead address */
		if (raw_target != top && !forin_is_continue_target (fb, raw_target)) {
			RVecHBCU32_push_back (&fb->forin_continue_targets, &raw_target);
		}
	}
	return SUCCESS_RESULT ();
}

/* Equal ignoring ASCII spaces (a materialized compare renders ` < ` where the
 * fused compare-jump renders `<`). */
static bool streq_nospace(const char *a, const char *b) {
	while (*a && *b) {
		if (*a == ' ') {
			a++;
			continue;
		}
		if (*b == ' ') {
			b++;
			continue;
		}
		if (*a != *b) {
			return false;
		}
		a++;
		b++;
	}
	while (*a == ' ') {
		a++;
	}
	while (*b == ' ') {
		b++;
	}
	return *a == *b;
}

/* True if two conditions render to the same text (used to match a loop entry
 * guard against the back-edge test). */
static bool conditions_match(HbcToken *a, bool inv_a, HbcToken *b, bool inv_b) {
	RStrBuf ba = { 0 };
	RStrBuf bb = { 0 };
	bool ok = false;
	r_strbuf_init (&ba);
	r_strbuf_init (&bb);
	if (append_condition_tokens (&ba, a, inv_a).code == RESULT_SUCCESS &&
		append_condition_tokens (&bb, b, inv_b).code == RESULT_SUCCESS &&
		r_strbuf_get (&ba) && r_strbuf_get (&bb)) {
		ok = streq_nospace (r_strbuf_get (&ba), r_strbuf_get (&bb));
	}
	r_strbuf_fini (&ba);
	r_strbuf_fini (&bb);
	return ok;
}

/* Render `cond` (a condition token chain) to a freshly allocated string, or
 * NULL on failure. Caller frees. */
static char *render_cond_string(HbcToken *cond, bool invert) {
	RStrBuf b = { 0 };
	r_strbuf_init (&b);
	if (append_condition_tokens (&b, cond, invert).code != RESULT_SUCCESS || !r_strbuf_get (&b)) {
		r_strbuf_fini (&b);
		return NULL;
	}
	return r_strbuf_drain_nofree (&b);
}

/* True if token `t` renders to register/identifier `reg`. */
static bool token_is_reg(HbcToken *t, const char *reg) {
	RStrBuf b = { 0 };
	bool eq = false;
	r_strbuf_init (&b);
	if (_hbc_token_to_string (t, &b).code == RESULT_SUCCESS && r_strbuf_get (&b)) {
		eq = streq_nospace (r_strbuf_get (&b), reg);
	}
	r_strbuf_fini (&b);
	return eq;
}

static bool stmt_refs_reg(HbcToken *head, const char *reg) {
	for (HbcToken *t = head; t; t = t->next) {
		if (token_is_reg (t, reg)) {
			return true;
		}
	}
	return false;
}

/* True if `head` is exactly `reg = <rhs>` with reg not read in the rhs. */
static bool stmt_is_pure_write(HbcToken *head, const char *reg) {
	if (!head || !head->next || head->next->type != HBC_TOKEN_TYPE_ASSIGNMENT || !token_is_reg (head, reg)) {
		return false;
	}
	for (HbcToken *t = head->next->next; t; t = t->next) {
		if (token_is_reg (t, reg)) {
			return false;
		}
	}
	return true;
}

/* The materialized guard's `R = cmp` is dead once the loop is a `while`: R is
 * overwritten at the loop top before any read and never read after the loop. */
static bool materialized_def_is_dead(const DecompiledFunctionBody *fb, const bool *dce, u32 top, u32 exit, const char *reg) {
	HbcToken *top_head = NULL;
	for (HbcTokenString *sj_iter = R_VEC_START_ITER (&fb->statements); sj_iter != R_VEC_END_ITER (&fb->statements); sj_iter++) {
		size_t sj = (size_t) (sj_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[sj]) {
			continue;
		}
		const HbcTokenString *s = RVecHbcTokenString_at (&fb->statements, sj);
		if (!s->assembly || !s->head) {
			continue;
		}
		u32 p = s->assembly->original_pos;
		if (p == top) {
			top_head = s->head;
		}
		if (p >= exit && stmt_refs_reg (s->head, reg)) {
			return false; /* read (or rewritten) after the loop */
		}
	}
	return top_head && stmt_is_pure_write (top_head, reg);
}

/* True if [a, b) overlaps any exception-handler region (so the guard might be
 * forced to goto-form across a catch boundary, blocking promotion). */
static bool range_hits_exc(const DecompiledFunctionBody *fb, u32 a, u32 b) {
	for (u32 i = 0; i < fb->exc_handlers_count; i++) {
		const ExceptionHandlerInfo *h = &fb->exc_handlers[i];
		if (h->start < b && a < h->end) {
			return true;
		}
		if (h->target >= a && h->target < b) {
			return true;
		}
	}
	return false;
}

/* True if `pos` sits inside another loop's body (nested), which can block
 * promotion or make the def-liveness reasoning unsound. */
static bool pos_inside_other_loop(const DecompiledFunctionBody *fb, u32 pos, u32 self_top) {
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		if (loop->top != self_top && pos >= loop->top && pos < loop->back_edge) {
			return true;
		}
	}
	ForeverLoop *forever_loop;
	R_VEC_FOREACH (&fb->forever_loops, forever_loop) {
		if (pos >= forever_loop->top && pos < forever_loop->exit) {
			return true;
		}
	}
	return false;
}

/* Promote do-while loops wrapped by a matching entry guard to `while` loops:
 * `if (C) { do { body } while (C); }` becomes `while (C) { body }`. The guard is
 * the conditional jump immediately before the loop top that skips to the loop
 * exit when its test (equal to the back-edge test) is false. */
/* True when `s` is a plain register/slot identifier (no operators), e.g. `r4`
 * or `_env0_slot3` — the shape a materialized comparison is stored under. */
static bool is_simple_ident(const char *s) {
	if (!s || !*s) {
		return false;
	}
	for (const char *p = s; *p; p++) {
		if (*p != '_' && !isalnum ((unsigned char)*p)) {
			return false;
		}
	}
	return true;
}

static Result detect_while_loops(DecompiledFunctionBody *fb, bool *dce) {
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		u32 top = loop->top;
		u32 back_edge = loop->back_edge;
		/* loop exit = first surviving statement after the back-edge; guard =
		 * statement just before the top; def = statement just before the guard. */
		u32 exit_addr = UINT32_MAX;
		HbcToken *be_head = NULL;
		u32 guard_pos = 0;
		HbcToken *ghead = NULL;
		u32 def_pos = 0;
		HbcToken *dhead = NULL;
		u32 def_si = UINT32_MAX;
		u32 guard_si = UINT32_MAX;
		for (HbcTokenString *sj_iter = R_VEC_START_ITER (&fb->statements); sj_iter != R_VEC_END_ITER (&fb->statements); sj_iter++) {
			size_t sj = (size_t) (sj_iter - R_VEC_START_ITER (&fb->statements));
			if (dce && dce[sj]) {
				continue;
			}
			const HbcTokenString *s = RVecHbcTokenString_at (&fb->statements, sj);
			if (!s->assembly || !s->head) {
				continue;
			}
			u32 p = s->assembly->original_pos;
			if (p == back_edge) {
				be_head = s->head;
			}
			if (p > back_edge && p < exit_addr) {
				exit_addr = p;
			}
			if (p < top) {
				if (!ghead || p > guard_pos) {
					def_pos = guard_pos;
					dhead = ghead;
					def_si = guard_si;
					guard_pos = p;
					ghead = s->head;
					guard_si = sj;
				} else if (!dhead || p > def_pos) {
					def_pos = p;
					dhead = s->head;
					def_si = sj;
				}
			}
		}
		if (exit_addr == UINT32_MAX) {
			continue;
		}
		/* record the exit for every loop (used for `break` reconstruction) */
		loop->exit_addr = exit_addr;
		if (!be_head || !ghead) {
			continue;
		}
		/* guard must be a conditional jump to the loop exit */
		if ((ghead->type != HBC_TOKEN_TYPE_JUMP_CONDITION && ghead->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) ||
			jump_is_unconditional (ghead) || jump_target_of (ghead) != exit_addr) {
			continue;
		}
		bool be_inv = be_head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION;
		/* fused guard: the jump already spells the same test as the back-edge */
		if (conditions_match (ghead->next, false, be_head->next, be_inv)) {
			loop->guard_pos = guard_pos;
			continue;
		}
		/* materialized guard: `R = cmp; if (R)` where the def's `cmp` equals the
		 * back-edge test. Render the while header from the back-edge condition. */
		if (!dhead || !dhead->next || dhead->next->type != HBC_TOKEN_TYPE_ASSIGNMENT) {
			continue;
		}
		char *gstr = render_cond_string (ghead->next, false);
		if (gstr && is_simple_ident (gstr)) {
			RStrBuf lhs = { 0 };
			r_strbuf_init (&lhs);
			if (_hbc_token_to_string (dhead, &lhs).code == RESULT_SUCCESS && r_strbuf_get (&lhs) &&
				streq_nospace (r_strbuf_get (&lhs), gstr) &&
				conditions_match (dhead->next->next, false, be_head->next, be_inv)) {
				loop->guard_pos = guard_pos;
				loop->while_cond = be_head->next;
				loop->while_cond_invert = be_inv;
				/* Drop the now-dead `R = cmp` materialization when the loop is
				 * sure to promote (no catch boundary / outer loop in the way)
				 * and R is overwritten at the loop top and unused after it. */
				if (def_si != UINT32_MAX && dce &&
					!range_hits_exc (fb, guard_pos, exit_addr) &&
					!pos_inside_other_loop (fb, guard_pos, top) &&
					materialized_def_is_dead (fb, dce, top, exit_addr, gstr)) {
					dce[def_si] = true;
				}
			}
			r_strbuf_fini (&lhs);
		}
		free (gstr);
	}
	return SUCCESS_RESULT ();
}

/* True when a goto at `pos` targeting `target` should render as `break;`:
 * `target` is the exit of the innermost do-while/while loop whose body contains
 * `pos`. for (;;) loops are excluded — their exit-if is kept structured and the
 * loop closes with its own `break;`, so converting jumps there would double it. */
static bool is_break_target(const DecompiledFunctionBody *fb, u32 pos, u32 target) {
	u32 best_span = UINT32_MAX;
	u32 best_exit = UINT32_MAX;
	bool found = false;
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		u32 top = loop->top;
		u32 be = loop->back_edge;
		u32 ex = loop->exit_addr;
		if (ex != 0 && pos >= top && pos < be && be - top < best_span) {
			best_span = be - top;
			best_exit = ex;
			found = true;
		}
	}
	/* a for (;;) body containing pos blocks an outer do-while break (it would be
	 * a labeled break out of the inner loop, not expressible) */
	ForeverLoop *forever_loop;
	R_VEC_FOREACH (&fb->forever_loops, forever_loop) {
		u32 top = forever_loop->top;
		u32 ex = forever_loop->exit;
		if (pos >= top && pos < ex && ex - top < best_span) {
			return false;
		}
	}
	return found && target == best_exit;
}

static int while_guard_index(const DecompiledFunctionBody *fb, u32 pos, u32 target) {
	size_t i = 0;
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		if (loop->guard_pos == pos && loop->exit_addr == target) {
			return (int)i;
		}
		i++;
	}
	return -1;
}

static bool forever_is_top(const DecompiledFunctionBody *fb, u32 addr) {
	for (ForeverLoop *i_iter = R_VEC_START_ITER (&fb->forever_loops); i_iter != R_VEC_END_ITER (&fb->forever_loops); i_iter++) {
		size_t i = (size_t) (i_iter - R_VEC_START_ITER (&fb->forever_loops));
		if (RVecForeverLoop_at (&fb->forever_loops, i)->top == addr) {
			return true;
		}
	}
	return false;
}

/* Detect infinite loops: a backward unconditional `goto top` whose loop body
 * ends in `if (cond) { ...; goto top; }`, so the if's false path exits the loop.
 * Renders as `for (;;) { ... break; }`. */
static Result detect_forever_loops(DecompiledFunctionBody *fb, const bool *dce) {
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		const HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		if (!st->head || !st->assembly) {
			continue;
		}
		HbcToken *head = st->head;
		if ((head->type != HBC_TOKEN_TYPE_JUMP_CONDITION && head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) || !jump_is_unconditional (head)) {
			continue;
		}
		u32 back_edge = st->assembly->original_pos;
		u32 raw_target = jump_target_of (head);
		if (raw_target >= back_edge) {
			continue;
		}
		u32 top = dowhile_snap_target (fb, dce, raw_target);
		if (top == UINT32_MAX || top >= back_edge || forin_is_continue_target (fb, top) || forever_is_top (fb, top)) {
			continue;
		}
		/* loop exit = first surviving statement after the back-edge */
		u32 exit = dowhile_snap_target (fb, dce, back_edge + 1);
		if (exit == UINT32_MAX) {
			continue;
		}
		/* require an enclosing if whose false path is the exit: a conditional
		 * jump in [top, back_edge) targeting exit. */
		bool has_exit_if = false;
		for (HbcTokenString *sj_iter = R_VEC_START_ITER (&fb->statements); sj_iter != R_VEC_END_ITER (&fb->statements); sj_iter++) {
			size_t sj = (size_t) (sj_iter - R_VEC_START_ITER (&fb->statements));
			if (has_exit_if) {
				break;
			}
			if (dce && dce[sj]) {
				continue;
			}
			const HbcTokenString *s2 = RVecHbcTokenString_at (&fb->statements, sj);
			if (!s2->head || !s2->assembly) {
				continue;
			}
			u32 p = s2->assembly->original_pos;
			has_exit_if = p >= top && p < back_edge &&
				(s2->head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || s2->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
				!jump_is_unconditional (s2->head) && jump_target_of (s2->head) == exit;
		}
		if (!has_exit_if) {
			continue;
		}
		ForeverLoop loop = forever_loop (top, exit);
		RVecForeverLoop_push_back (&fb->forever_loops, &loop);
		RVecHBCU32_push_back (&fb->forin_continue_targets, &top);
	}
	return SUCCESS_RESULT ();
}

/* Number of surviving jump statements that target `addr`. */
static u32 label_ref_count(const DecompiledFunctionBody *fb, const bool *dce, u32 addr) {
	u32 n = 0;
	for (HbcTokenString *i_iter = R_VEC_START_ITER (&fb->statements); i_iter != R_VEC_END_ITER (&fb->statements); i_iter++) {
		size_t i = (size_t) (i_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[i]) {
			continue;
		}
		const HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, i);
		if (st->head && (st->head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || st->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
			jump_target_of (st->head) == addr) {
			n++;
		}
	}
	return n;
}

/* Detect if/else regions: `if (cond) goto ELSE; <then>; goto END; ELSE: <else>;
 * END:` where the then-branch (the fall-through of the conditional) ends in an
 * unconditional `goto END` past the else entry. */
static Result detect_if_else(DecompiledFunctionBody *fb, const bool *dce, OutputBuffers *ob) {
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		const HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		if (!st->head || !st->assembly) {
			continue;
		}
		HbcToken *head = st->head;
		if ((head->type != HBC_TOKEN_TYPE_JUMP_CONDITION && head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) || jump_is_unconditional (head)) {
			continue;
		}
		u32 cond_pos = st->assembly->original_pos;
		u32 else_addr = jump_target_of (head);
		if (else_addr <= cond_pos) {
			continue;
		}
		/* last surviving statement strictly before else_addr */
		u32 goto_pos = UINT32_MAX;
		HbcToken *ghead = NULL;
		for (HbcTokenString *sj_iter = R_VEC_START_ITER (&fb->statements); sj_iter != R_VEC_END_ITER (&fb->statements); sj_iter++) {
			size_t sj = (size_t) (sj_iter - R_VEC_START_ITER (&fb->statements));
			if (sj <= si) {
				continue;
			}
			if (dce && dce[sj]) {
				continue;
			}
			const HbcTokenString *s2 = RVecHbcTokenString_at (&fb->statements, sj);
			if (!s2->assembly) {
				continue;
			}
			if (s2->assembly->original_pos >= else_addr) {
				break;
			}
			goto_pos = s2->assembly->original_pos;
			ghead = s2->head;
		}
		if (!ghead || (ghead->type != HBC_TOKEN_TYPE_JUMP_CONDITION && ghead->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) || !jump_is_unconditional (ghead)) {
			continue;
		}
		u32 end_addr = jump_target_of (ghead);
		if (end_addr <= else_addr) {
			continue;
		}
		IfElseRegion region = ifelse_region (cond_pos, else_addr, end_addr, goto_pos);
		RVecIfElseRegion_push_back (&ob->ifelse, &region);
	}
	return SUCCESS_RESULT ();
}

static IfElseRegion *ifelse_region_at(OutputBuffers *ob, u32 cond_pos, u32 else_addr) {
	IfElseRegion *region;
	R_VEC_FOREACH (&ob->ifelse, region) {
		if (region->cond_pos == cond_pos && region->else_addr == else_addr) {
			return region;
		}
	}
	return NULL;
}

/* True if the else region [cond_pos, end_addr] would cross a structured catch
 * boundary or exit a do-while body (its `}` would then mis-nest). */
static bool ifelse_region_crosses(const DecompiledFunctionBody *fb, const StructuredCatch *plans, u32 nplans, u32 cond_pos, u32 end_addr) {
	for (u32 ci = 0; ci < nplans; ci++) {
		const StructuredCatch *p = &plans[ci];
		if ((cond_pos < p->try_start && p->try_start <= end_addr) ||
			(cond_pos < p->catch_start && p->catch_start <= end_addr) ||
			(cond_pos < p->catch_end && p->catch_end <= end_addr)) {
			return true;
		}
	}
	DowhileLoop *loop;
	R_VEC_FOREACH (&fb->dowhile_loops, loop) {
		u32 be = loop->back_edge;
		if (cond_pos >= loop->top && cond_pos < be && end_addr > be) {
			return true;
		}
	}
	return false;
}

/* Suppress a join label that an active if/else folded away (its only referrer
 * was the structured if-condition jump or the suppressed then-goto). */
static bool ifelse_label_suppressed(const OutputBuffers *ob, const DecompiledFunctionBody *fb, const bool *dce, u32 addr) {
	IfElseRegion *r;
	R_VEC_FOREACH (&ob->ifelse, r) {
		if (!r->active) {
			continue;
		}
		if ((addr == r->else_addr || addr == r->end_addr) && label_ref_count (fb, dce, addr) == 1) {
			return true;
		}
	}
	return false;
}

/* Count how many times register `reg` is read (right-hand reg token) in a
 * statement's token chain. */
static int count_rhr(const HbcToken *head, int reg) {
	int n = 0;
	for (const HbcToken *t = head; t; t = t->next) {
		if (t->type == HBC_TOKEN_TYPE_RIGHT_HAND_REG && ((const HbcRightHandRegToken *)t)->reg_num == reg) {
			n++;
		}
	}
	return n;
}

/* Classify a single-token rhs for forward substitution. Returns true and sets
 * *input_reg to the source register a register copy / `try_get (rN…)` reads (-1
 * for a side-effect-free literal/closure), and *is_getter when the rhs is a
 * property read whose getter must not be moved across a side effect. Multi-token
 * and other call-like raw tokens are rejected. */
static bool classify_single_rhs(const HbcToken *rhs, int *input_reg, bool *is_getter) {
	*input_reg = -1;
	*is_getter = false;
	if (!rhs || rhs->next) {
		return false;
	}
	if (rhs->type == HBC_TOKEN_TYPE_FUNCTION_TABLE_INDEX || rhs->type == HBC_TOKEN_TYPE_ARRAY_LITERAL) {
		return true;
	}
	if (rhs->type == HBC_TOKEN_TYPE_RIGHT_HAND_REG) {
		*input_reg = ((const HbcRightHandRegToken *)rhs)->reg_num;
		return true;
	}
	if (rhs->type == HBC_TOKEN_TYPE_RAW) {
		const char *t = ((const HbcRawToken *)rhs)->text;
		if (!t) {
			return false;
		}
		if (!strchr (t, '(')) {
			return true; /* literal: number, string, array, `{}`, identifier */
		}
		/* `try_get (rN.prop)` — a single-token property read; fold it, tracking
		 * the object register (parsed after the prefix) as a getter input. */
		if (strncmp (t, "try_get(r", 9) == 0 && t[9] >= '0' && t[9] <= '9') {
			*input_reg = atoi (t + 9);
			*is_getter = true;
			return true;
		}
		return false; /* other parenthesised raw token: a call/construct */
	}
	return false;
}

/* True if the statement contains a call/construct (` (`) or a property access
 *(dot accessor) — a getter rhs must not be forward-substituted across one. */
static bool stmt_side_effecting(const HbcToken *head) {
	for (const HbcToken *t = head; t; t = t->next) {
		if (t->type == HBC_TOKEN_TYPE_DOT_ACCESSOR) {
			return true;
		}
		if (t->type == HBC_TOKEN_TYPE_RAW && ((const HbcRawToken *)t)->text && strchr (((const HbcRawToken *)t)->text, '(')) {
			return true;
		}
	}
	return false;
}

static bool stmt_writes_reg(const HbcToken *head, int reg) {
	return head && head->type == HBC_TOKEN_TYPE_LEFT_HAND_REG && ((const HbcLeftHandRegToken *)head)->reg_num == reg;
}

/* True if every token in the statement exposes its register operands as plain
 * left/right-hand reg tokens. Special tokens (for-in, switch, environment,
 * generator, catch) carry registers in int fields that the read counter cannot
 * see, so substituting across them could silently fold a multi-use register. */
static bool stmt_is_simple(const HbcToken *head) {
	for (const HbcToken *t = head; t; t = t->next) {
		switch (t->type) {
		case HBC_TOKEN_TYPE_RAW:
		case HBC_TOKEN_TYPE_LEFT_HAND_REG:
		case HBC_TOKEN_TYPE_RIGHT_HAND_REG:
		case HBC_TOKEN_TYPE_ASSIGNMENT:
		case HBC_TOKEN_TYPE_LEFT_PARENTHESIS:
		case HBC_TOKEN_TYPE_RIGHT_PARENTHESIS:
		case HBC_TOKEN_TYPE_DOT_ACCESSOR:
		case HBC_TOKEN_TYPE_BIND:
		case HBC_TOKEN_TYPE_RETURN_DIRECTIVE:
		case HBC_TOKEN_TYPE_THROW_DIRECTIVE:
		case HBC_TOKEN_TYPE_FUNCTION_TABLE_INDEX:
		case HBC_TOKEN_TYPE_ARRAY_LITERAL:
			break;
		default:
			return false;
		}
	}
	return true;
}

/* Collect the registers a special token references through int fields (invisible
 * to the right-hand-reg counter). Returns the count, filling regs[0..ret). */
static int special_token_regs(const HbcToken *t, int regs[5]) {
	int n = 0;
	switch (t->type) {
	case HBC_TOKEN_TYPE_GET_ENVIRONMENT: regs[n++] = ((const HbcGetEnvironmentToken *)t)->reg_num; break;
	case HBC_TOKEN_TYPE_LOAD_FROM_ENVIRONMENT: regs[n++] = ((const HbcLoadFromEnvironmentToken *)t)->reg_num; break;
	case HBC_TOKEN_TYPE_NEW_ENVIRONMENT: regs[n++] = ((const HbcNewEnvironmentToken *)t)->reg_num; break;
	case HBC_TOKEN_TYPE_NEW_INNER_ENVIRONMENT:
		{
			const HbcNewInnerEnvironmentToken *e = (const HbcNewInnerEnvironmentToken *)t;
			regs[n++] = e->dest_register;
			regs[n++] = e->parent_register;
			break;
		}
	case HBC_TOKEN_TYPE_SWITCH_IMM: regs[n++] = ((const HbcSwitchImmToken *)t)->value_reg; break;
	case HBC_TOKEN_TYPE_STORE_TO_ENVIRONMENT:
		{
			const HbcStoreToEnvironmentToken *e = (const HbcStoreToEnvironmentToken *)t;
			regs[n++] = e->env_register;
			regs[n++] = e->value_register;
			break;
		}
	case HBC_TOKEN_TYPE_FOR_IN_LOOP_INIT:
		{
			const HbcForInLoopInitToken *e = (const HbcForInLoopInitToken *)t;
			regs[n++] = e->obj_props_register;
			regs[n++] = e->obj_register;
			regs[n++] = e->iter_index_register;
			regs[n++] = e->iter_size_register;
			break;
		}
	case HBC_TOKEN_TYPE_FOR_IN_LOOP_NEXT_ITER:
		{
			const HbcForInLoopNextIterToken *e = (const HbcForInLoopNextIterToken *)t;
			regs[n++] = e->next_value_register;
			regs[n++] = e->obj_props_register;
			regs[n++] = e->obj_register;
			regs[n++] = e->iter_index_register;
			regs[n++] = e->iter_size_register;
			break;
		}
	case HBC_TOKEN_TYPE_RESUME_GENERATOR:
		{
			const HbcResumeGeneratorToken *e = (const HbcResumeGeneratorToken *)t;
			regs[n++] = e->result_out_reg;
			regs[n++] = e->return_bool_out_reg;
			break;
		}
	case HBC_TOKEN_TYPE_CATCH_BLOCK_START: regs[n++] = ((const HbcCatchBlockStartToken *)t)->arg_register; break;
	default: break;
	}
	return n;
}

/* Forward-substitute single-use temporaries into their consumer:
 * `rN = <literal/closure/array/rM>; … f (…, rN, …)` splices the value into the use
 * and drops the def. A fold is allowed only when rN's value cannot be read after
 * this def except at the use — either it is redefined within the same basic block
 *(`contained`), or it is read exactly once function-wide and never through a
 * special token's hidden register field. Bounded to straight-line, non-jump uses;
 * register-copy sources must be unmodified up to the use. */
static Result forward_substitute(DecompiledFunctionBody *fb, bool *dce, const U32Set *labels) {
	u32 cap = fb->function_object? fb->function_object->frameSize: 0;
	if (cap == 0) {
		return SUCCESS_RESULT ();
	}
	/* Function-wide tallies (folding only moves a read, so these stay valid):
	 * reads_fw[r] = right-hand-reg read count; field_use[r] = referenced by a
	 * special token via an int field the read counter can't see. */
	int *reads_fw = (int *)calloc (cap, sizeof (int));
	bool *field_use = (bool *)calloc (cap, sizeof (bool));
	if (!reads_fw || !field_use) {
		free (reads_fw);
		free (field_use);
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "forward_substitute alloc");
	}
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		for (const HbcToken *t = RVecHbcTokenString_at (&fb->statements, si)->head; t; t = t->next) {
			if (t->type == HBC_TOKEN_TYPE_RIGHT_HAND_REG) {
				int r = ((const HbcRightHandRegToken *)t)->reg_num;
				if (r >= 0 && (u32)r < cap) {
					reads_fw[r]++;
				}
			} else {
				int regs[5];
				int n = special_token_regs (t, regs);
				for (int i = 0; i < n; i++) {
					if (regs[i] >= 0 && (u32)regs[i] < cap) {
						field_use[regs[i]] = true;
					}
				}
			}
		}
	}
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&fb->statements); si_iter != R_VEC_END_ITER (&fb->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&fb->statements));
		if (dce && dce[si]) {
			continue;
		}
		HbcTokenString *st = RVecHbcTokenString_at (&fb->statements, si);
		HbcToken *head = st->head;
		if (!head || !st->assembly || head->type != HBC_TOKEN_TYPE_LEFT_HAND_REG ||
			!head->next || head->next->type != HBC_TOKEN_TYPE_ASSIGNMENT) {
			continue;
		}
		HbcToken *rhs = head->next->next;
		int input_reg = -1;
		bool is_getter = false;
		if (!classify_single_rhs (rhs, &input_reg, &is_getter)) {
			continue;
		}
		int rN = ((HbcLeftHandRegToken *)head)->reg_num;
		if (input_reg == rN || (u32)rN >= cap) {
			continue; /* `rN = rN` no-op, or out of range */
		}
		/* the def must not be a branch target (straight-line into the use) */
		if (u32set_contains (labels, st->assembly->original_pos)) {
			continue;
		}
		int use_si = -1;
		int reads = 0;
		bool bail = false;
		bool contained = false;
		for (HbcTokenString *sj_iter = R_VEC_START_ITER (&fb->statements); sj_iter != R_VEC_END_ITER (&fb->statements); sj_iter++) {
			size_t sj = (size_t) (sj_iter - R_VEC_START_ITER (&fb->statements));
			if (sj <= si) {
				continue;
			}
			if (bail) {
				break;
			}
			if (dce && dce[sj]) {
				continue;
			}
			HbcTokenString *sj_st = RVecHbcTokenString_at (&fb->statements, sj);
			if (!sj_st->head || !sj_st->assembly) {
				continue;
			}
			if (u32set_contains (labels, sj_st->assembly->original_pos)) {
				break; /* basic-block boundary: rN's value escapes */
			}
			HbcToken *jh = sj_st->head;
			bool is_jump = jh->type == HBC_TOKEN_TYPE_JUMP_CONDITION || jh->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION;
			/* Bail on statements whose registers aren't fully visible (for-in,
			 * switch, env, …): the read count below would be unreliable. Jumps
			 * are handled separately as basic-block terminators. */
			if (!is_jump && !stmt_is_simple (jh)) {
				bail = true;
				break;
			}
			int r = count_rhr (jh, rN);
			if (r > 0) {
				if (is_jump) {
					bail = true; /* don't fold into conditions (loop matching) */
					break;
				}
				reads += r;
				if (use_si < 0) {
					use_si = (int)sj;
				}
			} else if (use_si < 0) {
				/* a register copy needs its source unchanged up to the use; a
				 * getter must not move across a call or property access. */
				if (input_reg >= 0 && stmt_writes_reg (jh, input_reg)) {
					bail = true;
					break;
				}
				if (is_getter && stmt_side_effecting (jh)) {
					bail = true;
					break;
				}
			}
			if (stmt_writes_reg (jh, rN)) {
				/* rN redefined before the block ends: its value is contained, so
				 * no later block can read this def — safe to substitute. */
				contained = true;
				break;
			}
			if (is_jump) {
				break; /* basic-block terminator: rN's value escapes */
			}
		}
		/* value safety: contained in this block, or read exactly once across the
		 * whole function with no hidden field reference. */
		bool safe = contained || (reads_fw[rN] == 1 && !field_use[rN]);
		if (bail || use_si < 0 || reads != 1 || !safe) {
			continue;
		}
		/* splice the rhs in place of the single RHR (rN) in the use */
		HbcTokenString *use = RVecHbcTokenString_at (&fb->statements, use_si);
		HbcToken *prev = NULL;
		HbcToken *target = NULL;
		for (HbcToken *t = use->head; t; prev = t, t = t->next) {
			if (t->type == HBC_TOKEN_TYPE_RIGHT_HAND_REG && ((HbcRightHandRegToken *)t)->reg_num == rN) {
				target = t;
				break;
			}
		}
		if (!target || !prev) {
			continue;
		}
		head->next->next = NULL; /* detach rhs; leaves the def as `rN =` */
		rhs->next = target->next;
		prev->next = rhs;
		_hbc_token_free (target);
		/* The def is left as an empty `rN =` (head + assignment, no rhs); the
		 * output loop skips its body AFTER running structural emission for its
		 * position, so a folded def that is a loop/frame anchor still opens its
		 * block. (Not DCE'd, which would skip the structural emission too.) */
	}
	free (reads_fw);
	free (field_use);
	return SUCCESS_RESULT ();
}

Result _hbc_output_code(HermesDecompiler *state, DecompiledFunctionBody *function_body) {
	if (!state || !function_body) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_output_code args");
	}
	RStrBuf *out = &state->output;

	/* Function header line prefix: offset in pd:ho mode, indentation otherwise */
	if (state->options.show_offsets) {
		RETURN_IF_ERROR (r_strbuf_appendf (out, "0x%08llx: ", (unsigned long long)state->options.function_base));
	} else if (!state->inlining_function && !function_body->is_global) {
		RETURN_IF_ERROR (append_indent (out, state->indent_level));
	}
	if (function_body->is_async) {
		RETURN_IF_ERROR (r_strbuf_append (out, "async "));
	}
	if (function_body->is_global) {
		RETURN_IF_ERROR (r_strbuf_append (out, "function global() {"));
	} else {
		RETURN_IF_ERROR (r_strbuf_append (out, function_body->is_generator? "function* ": "function "));
		RETURN_IF_ERROR (r_strbuf_append (out, function_body->function_name? function_body->function_name: "anonymous"));
		RETURN_IF_ERROR (r_strbuf_append (out, "("));
		u32 pcnt = function_body->function_object? function_body->function_object->paramCount: 0;
		for (u32 i = 0; i < pcnt; i++) {
			RETURN_IF_ERROR (r_strbuf_appendf (out, i? ", a%u": "a%u", i));
		}
		RETURN_IF_ERROR (r_strbuf_append (out, ") {"));
	}
	/* First priority: r2 comment at function start, then name/env fallback */
	char *r2_comment = state->options.comment_callback? state->options.comment_callback (state->options.comment_context, state->options.function_base): NULL;
	if (r2_comment) {
		RETURN_IF_ERROR (r_strbuf_append (out, " // "));
		RETURN_IF_ERROR (r_strbuf_append (out, r2_comment));
		free (r2_comment);
	} else if (!function_body->is_global && !state->options.suppress_comments &&
		(function_body->is_closure || function_body->is_generator)) {
		if (function_body->function_name && *function_body->function_name) {
			RETURN_IF_ERROR (r_strbuf_append (out, " // Original name: "));
			RETURN_IF_ERROR (r_strbuf_append (out, function_body->function_name));
			if (function_body->environment_id >= 0) {
				RETURN_IF_ERROR (r_strbuf_append (out, ", environment: r"));
				RETURN_IF_ERROR (r_strbuf_appendf (out, "%d", function_body->environment_id));
			}
		} else if (function_body->environment_id >= 0) {
			RETURN_IF_ERROR (r_strbuf_append (out, " // Environment: r"));
			RETURN_IF_ERROR (r_strbuf_appendf (out, "%d", function_body->environment_id));
		}
	}
	RETURN_IF_ERROR (r_strbuf_append (out, "\n"));
	state->indent_level++;

	/* Collect sorted nested-frame start/end address lists */
	OutputBuffers ob = { 0 };
	u32 nf = (u32)RVecNestedFrame_length (&function_body->nested_frames);
	ob.frame_starts = (nf? (u32 *)malloc (nf * sizeof (u32)): NULL);
	ob.frame_ends = (nf? (u32 *)malloc (nf * sizeof (u32)): NULL);
	if ((nf && (!ob.frame_starts || !ob.frame_ends))) {
		output_buffers_fini (&ob);
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "oom nested frame lists");
	}
	for (u32 i = 0; i < nf; i++) {
		ob.frame_starts[i] = RVecNestedFrame_at (&function_body->nested_frames, i)->start_address;
		ob.frame_ends[i] = RVecNestedFrame_at (&function_body->nested_frames, i)->end_address;
	}
	qsort (ob.frame_starts, nf, sizeof (u32), cmp_u32);
	qsort (ob.frame_ends, nf, sizeof (u32), cmp_u32);
	u32 frame_start_idx = 0;
	u32 frame_end_idx = 0;

	/* Dead Code Elimination: identify statements with unused register assignments */
	bool *dce = NULL;
	Result dce_result = identify_dead_assignments (function_body, &dce);
	if (dce_result.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		return dce_result;
	}

	Result dw_result = detect_dowhile_loops (function_body, dce);
	if (dw_result.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		return dw_result;
	}
	Result wl_result = detect_while_loops (function_body, dce);
	if (wl_result.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		return wl_result;
	}
	Result fl_result = detect_forever_loops (function_body, dce);
	if (fl_result.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		return fl_result;
	}

	u32 plan_func_sz = function_body->function_object? function_body->function_object->bytecodeSizeInBytes: 0;
	U32Set goto_labels = { 0 };
	Result lbl_init = u32set_init (&goto_labels, plan_func_sz + 1);
	if (lbl_init.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		return lbl_init;
	}
	u32 end_label_addr = UINT32_MAX;
	Result labels_res = collect_labels (function_body, dce, plan_func_sz, &goto_labels, &end_label_addr);
	if (labels_res.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		u32set_free (&goto_labels);
		return labels_res;
	}
	/* Emit labels in address order. A target need not land exactly on a
	 * surviving statement (it may be DCE'd or sit between statements), so a
	 * label is flushed before the first statement at or past its address. */
	u32 goto_label_count = (u32)RVecHBCU32_length (&goto_labels.data);
	qsort (R_VEC_START_ITER (&goto_labels.data), goto_label_count, sizeof (u32), cmp_u32);
	u32 label_idx = 0;

	StructuredCatch *catch_plans = NULL;
	u32 catch_plan_count = 0;
	Result catch_res = build_structured_catches (function_body, dce, plan_func_sz, &catch_plans, &catch_plan_count);
	if (catch_res.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		u32set_free (&goto_labels);
		return catch_res;
	}

	Result ie_res = detect_if_else (function_body, dce, &ob);
	if (ie_res.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		u32set_free (&goto_labels);
		free (catch_plans);
		return ie_res;
	}

	Result fs_res = forward_substitute (function_body, dce, &goto_labels);
	if (fs_res.code != RESULT_SUCCESS) {
		output_buffers_fini (&ob);
		free (dce);
		u32set_free (&goto_labels);
		free (catch_plans);
		return fs_res;
	}

	hbc_debug_printf ("[_hbc_output_code] START function_base=0x%llx, stmt_count=%u\n",
		(unsigned long long)state->options.function_base,
		(u32)RVecHbcTokenString_length (&function_body->statements));
	for (HbcTokenString *si_iter = R_VEC_START_ITER (&function_body->statements); si_iter != R_VEC_END_ITER (&function_body->statements); si_iter++) {
		size_t si = (size_t) (si_iter - R_VEC_START_ITER (&function_body->statements));
		/* Stop when budget exhausted or earlier phase (pass2) flagged it. */
		size_t output_size = r_strbuf_length (out) - state->replaced_array_bytes + r_strbuf_length (&state->array_definitions);
		if (state->output_truncated || (state->options.max_output_bytes > 0 && output_size >= (size_t)state->options.max_output_bytes)) {
			state->output_truncated = true;
			if (!state->truncation_marker_emitted) {
				state->truncation_marker_emitted = true;
				append_indent (out, state->indent_level);
				r_strbuf_append (out,
					"// [output truncated: raise 'r2hermes.max_ast'/'r2hermes.max_bytes' (0=unlimited) for full output]\n");
			}
			break;
		}
		/* Skip dead code */
		if (dce && dce[si]) {
			continue;
		}
		HbcTokenString *st = RVecHbcTokenString_at (&function_body->statements, si);
		ParsedInstruction *asm_ref = st->assembly;
		if (si < 10) {
			hbc_debug_printf ("[_hbc_output_code] stmt %u: asm_ref=%p\n", si, (void *)asm_ref);
		}
		if (asm_ref) {
			u32 pos = asm_ref->original_pos;
			StructuredCatch *catch_end = structured_catch_at (catch_plans, catch_plan_count, pos, 'm');
			if (catch_end) {
				catch_end->catch_open = false;
				RETURN_IF_ERROR (emit_close_brace (state, out));
			}

			/* Close frames */
			while (frame_end_idx < nf && ob.frame_ends[frame_end_idx] == pos) {
				frame_end_idx++;
				RETURN_IF_ERROR (emit_close_brace (state, out));
			}

			RETURN_IF_ERROR (close_if_blocks (state, out, &ob, pos));

			/* Infinite-loop exit: the enclosing if (kept structured) has closed,
			 * so the fall-through here `break;`s out and the `for (;;)` closes. */
			for (ForeverLoop *fl_iter = R_VEC_START_ITER (&function_body->forever_loops); fl_iter != R_VEC_END_ITER (&function_body->forever_loops); fl_iter++) {
				size_t fl = (size_t) (fl_iter - R_VEC_START_ITER (&function_body->forever_loops));
				if (RVecForeverLoop_at (&function_body->forever_loops, fl)->exit == pos) {
					RETURN_IF_ERROR (append_indent (out, state->indent_level));
					RETURN_IF_ERROR (r_strbuf_append (out, "break;\n"));
					RETURN_IF_ERROR (emit_close_brace (state, out));
				}
			}

			/* Goto target labels for control flow that does not nest as if-blocks */
			while (label_idx < goto_label_count && R_VEC_START_ITER (&goto_labels.data)[label_idx] <= pos) {
				u32 la = R_VEC_START_ITER (&goto_labels.data)[label_idx];
				if (!structured_catch_at (catch_plans, catch_plan_count, la, 'c') &&
					!ifelse_label_suppressed (&ob, function_body, dce, la)) {
					RETURN_IF_ERROR (emit_label (out, state->options.function_base + la, false));
				}
				label_idx++;
			}

			/* Open frames */
			while (frame_start_idx < nf && ob.frame_starts[frame_start_idx] == pos) {
				frame_start_idx++;
				RETURN_IF_ERROR (append_indent (out, state->indent_level));
				RETURN_IF_ERROR (r_strbuf_append (out, "{\n"));
				state->indent_level++;
			}
			if (structured_catch_at (catch_plans, catch_plan_count, pos, 's')) {
				RETURN_IF_ERROR (append_indent (out, state->indent_level));
				RETURN_IF_ERROR (r_strbuf_append (out, "try {\n"));
				state->indent_level++;
			}
			/* do-while loop top: the back-edge below closes it as `} while`.
			 * A promoted loop opens as `while (cond) {` at its guard instead. */
			int dw_top = dowhile_loop_at_top (function_body, pos);
			if (dw_top >= 0 && !RVecDowhileLoop_at (&function_body->dowhile_loops, dw_top)->promoted) {
				RETURN_IF_ERROR (append_indent (out, state->indent_level));
				RETURN_IF_ERROR (r_strbuf_append (out, "do {\n"));
				state->indent_level++;
			}
			/* infinite loop top: `for (;;) {`; the backward goto becomes a
			 * `continue` and the exit emits `break;` then the close. */
			if (forever_is_top (function_body, pos)) {
				RETURN_IF_ERROR (append_indent (out, state->indent_level));
				RETURN_IF_ERROR (r_strbuf_append (out, "for (;;) {\n"));
				state->indent_level++;
			}
		}

		if (!st->head) {
			continue;
		}

		HbcToken *head = st->head;
		/* A def emptied by forward substitution (`rN =` with no rhs) is dropped
		 * here — after the structural block above ran for its position, so a
		 * folded def that anchors a loop/frame still opened its block. */
		if (head->type == HBC_TOKEN_TYPE_LEFT_HAND_REG && head->next &&
			head->next->type == HBC_TOKEN_TYPE_ASSIGNMENT && !head->next->next) {
			continue;
		}
		StructuredCatch *try_end = asm_ref? structured_catch_at (catch_plans, catch_plan_count, asm_ref->original_pos, 'e'): NULL;
		if (try_end && (head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
			jump_is_unconditional (head) && jump_target_of (head) == try_end->catch_end) {
			continue;
		}

		StructuredCatch *catch_start = asm_ref? structured_catch_at (catch_plans, catch_plan_count, asm_ref->original_pos, 'c'): NULL;
		if (catch_start) {
			RETURN_IF_ERROR (close_if_blocks (state, out, &ob, UINT32_MAX));
			state->indent_level--;
			RETURN_IF_ERROR (append_indent (out, state->indent_level));
			RETURN_IF_ERROR (r_strbuf_appendf (out, "} catch (r%d) {\n", catch_start->catch_reg));
			state->indent_level++;
			catch_start->catch_open = true;
			continue;
		}

		if (st->head->type == HBC_TOKEN_TYPE_CATCH_BLOCK_START) {
			RETURN_IF_ERROR (close_if_blocks (state, out, &ob, UINT32_MAX));
		}

		/* Suppress the trailing then-goto of a recovered if/else; the `} else {`
		 * at the join replaces it. */
		if (asm_ref && (u32)RVecIfFrame_length (&ob.if_block_stack) > 0 &&
			RVecIfFrame_at (&ob.if_block_stack, (u32)RVecIfFrame_length (&ob.if_block_stack) - 1)->goto_pos == asm_ref->original_pos &&
			(head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
			jump_is_unconditional (head)) {
			continue;
		}

		/* do-while back-edge: render the closing `} while (cond);` in place of
		 * the backward conditional `if (cond) goto top`. For a promoted while
		 * loop the back-edge is implicit in the `while` header, so drop it. */
		if (asm_ref && (head->type == HBC_TOKEN_TYPE_JUMP_CONDITION || head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) &&
			!jump_is_unconditional (head)) {
			int dw_be = dowhile_loop_at_backedge (function_body, asm_ref->original_pos);
			if (dw_be >= 0) {
				if (RVecDowhileLoop_at (&function_body->dowhile_loops, dw_be)->promoted) {
					continue;
				}
				state->indent_level--;
				RETURN_IF_ERROR (append_indent (out, state->indent_level));
				RETURN_IF_ERROR (r_strbuf_append (out, "} while ("));
				RETURN_IF_ERROR (append_condition_tokens (out, head->next, head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION));
				RETURN_IF_ERROR (r_strbuf_append (out, ");\n"));
				continue;
			}
		}

		/* Calculate absolute address for offset display and comments */
		u64 abs_addr = 0;
		if (asm_ref) {
			abs_addr = state->options.function_base + asm_ref->original_pos;
		}

		/* Show offset if requested (pd:ho mode) */
		if (state->options.show_offsets && asm_ref) {
			RETURN_IF_ERROR (r_strbuf_appendf (out, "0x%08llx: ", (unsigned long long)abs_addr));
			/* Add indentation after offset */
			RETURN_IF_ERROR (append_indent (out, state->indent_level));
		} else {
			RETURN_IF_ERROR (append_indent (out, state->indent_level));
		}

		/* SwitchImm: emit a real case dispatch instead of the bare token */
		if (asm_ref && asm_ref->opcode == OP_SwitchImm && asm_ref->switch_jump_table && asm_ref->switch_jump_table_size > 0) {
			RETURN_IF_ERROR (emit_switch_block (state, out, asm_ref));
			continue;
		}

		/* Detect `for (` header used as a block statement */
		bool is_block_stmt = false;
		if (st->head && st->head->type == HBC_TOKEN_TYPE_RAW) {
			HbcRawToken *rt = (HbcRawToken *)st->head;
			if (rt->text && strcmp (rt->text, "for") == 0 && st->head->next && st->head->next->type == HBC_TOKEN_TYPE_LEFT_PARENTHESIS) {
				is_block_stmt = true;
			}
		}

		bool emitted_statement = false;
		bool tail_inline_closure = false;
		if (head->type == HBC_TOKEN_TYPE_SAVE_GENERATOR) {
			u32 ret_si = si + 1;
			while (ret_si < (u32)RVecHbcTokenString_length (&function_body->statements) && dce && dce[ret_si]) {
				ret_si++;
			}
			HbcTokenString *ret = (ret_si < (u32)RVecHbcTokenString_length (&function_body->statements))? RVecHbcTokenString_at (&function_body->statements, ret_si): NULL;
			u32 ret_pos = (ret && ret->assembly)? ret->assembly->original_pos: UINT32_MAX;
			if (ret && ret->head && ret->head->type == HBC_TOKEN_TYPE_RETURN_DIRECTIVE && !u32set_contains (&goto_labels, ret_pos)) {
				RETURN_IF_ERROR (r_strbuf_append (out, "yield"));
				if (ret->head->next) {
					RETURN_IF_ERROR (r_strbuf_appendf (out, "%c", ' '));
					RETURN_IF_ERROR (append_plain_tokens (state, out, ret->head->next));
				}
				si = ret_si;
				emitted_statement = true;
			}
		}
		if (!emitted_statement && (head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION || head->type == HBC_TOKEN_TYPE_JUMP_CONDITION)) {
			u32 target_addr = jump_target_of (head);
			/* Jumps that leave the function share a single end label. */
			u32 lbl_rel = (target_addr >= plan_func_sz)? plan_func_sz: target_addr;
			unsigned long long lbl_abs = (unsigned long long) (state->options.function_base + lbl_rel);

			bool is_continue = forin_is_continue_target (function_body, target_addr);
			u32 pos = asm_ref? asm_ref->original_pos: 0;
			bool is_break = !is_continue && is_break_target (function_body, pos, target_addr);

			if (jump_is_unconditional (head)) {
				/* A bare jump to a loop top is a `continue`, to a loop exit a
				 * `break`; otherwise a plain goto. */
				if (is_continue) {
					RETURN_IF_ERROR (r_strbuf_append (out, "continue;\n"));
				} else if (is_break) {
					RETURN_IF_ERROR (r_strbuf_append (out, "break;\n"));
				} else {
					RETURN_IF_ERROR (emit_goto (out, lbl_abs));
				}
				continue;
			}

			/* Force goto-form when an if-block would cross a structured
			 * try/catch boundary (open/close brace mismatch); otherwise allow
			 * structured if-blocks even in functions that contain catches. */
			bool crosses_catch = false;
			for (u32 ci = 0; ci < catch_plan_count && !crosses_catch; ci++) {
				const StructuredCatch *p = &catch_plans[ci];
				crosses_catch = (pos < p->try_start && p->try_start <= target_addr) ||
					(pos < p->catch_start && p->catch_start <= target_addr) ||
					(pos < p->catch_end && p->catch_end <= target_addr);
			}
			/* An if-block inside a do-while body whose target jumps past the
			 * back-edge would close after `} while`; keep it as a goto. */
			bool crosses_loop = false;
			for (DowhileLoop *li_iter = R_VEC_START_ITER (&function_body->dowhile_loops); li_iter != R_VEC_END_ITER (&function_body->dowhile_loops); li_iter++) {
				size_t li = (size_t) (li_iter - R_VEC_START_ITER (&function_body->dowhile_loops));
				if (crosses_loop) {
					break;
				}
				u32 be = RVecDowhileLoop_at (&function_body->dowhile_loops, li)->back_edge;
				crosses_loop = (pos >= RVecDowhileLoop_at (&function_body->dowhile_loops, li)->top && pos < be && target_addr > be);
			}
			/* An if-block inside a for (;;) body whose target jumps past the loop
			 * exit would close after the loop; keep it as a goto (break). */
			bool crosses_forever = false;
			for (ForeverLoop *fl_iter = R_VEC_START_ITER (&function_body->forever_loops); fl_iter != R_VEC_END_ITER (&function_body->forever_loops); fl_iter++) {
				size_t fl = (size_t) (fl_iter - R_VEC_START_ITER (&function_body->forever_loops));
				if (crosses_forever) {
					break;
				}
				u32 fexit = RVecForeverLoop_at (&function_body->forever_loops, fl)->exit;
				crosses_forever = (pos >= RVecForeverLoop_at (&function_body->forever_loops, fl)->top && pos < fexit && target_addr > fexit);
			}
			bool goto_form = is_continue || is_break || crosses_catch || crosses_loop || crosses_forever || target_addr <= pos ||
				((u32)RVecIfFrame_length (&ob.if_block_stack) > 0 && target_addr > RVecIfFrame_at (&ob.if_block_stack, (u32)RVecIfFrame_length (&ob.if_block_stack) - 1)->end);
			/* A matching entry guard opens its loop as `while (cond) {` (the
			 * inner do/while is suppressed); otherwise a plain `if (cond)`. */
			int wl = (!goto_form && !is_continue)? while_guard_index (function_body, pos, target_addr): -1;
			if (wl >= 0) {
				RVecDowhileLoop_at (&function_body->dowhile_loops, wl)->promoted = true;
			}
			RETURN_IF_ERROR (r_strbuf_append (out, wl >= 0? "while (": "if ("));
			/* A materialized guard (`R=cmp; if (R)`) renders the real test from
			 * the back-edge condition instead of the bare register. */
			if (wl >= 0 && RVecDowhileLoop_at (&function_body->dowhile_loops, wl)->while_cond) {
				RETURN_IF_ERROR (append_condition_tokens (out, (HbcToken *)RVecDowhileLoop_at (&function_body->dowhile_loops, wl)->while_cond, RVecDowhileLoop_at (&function_body->dowhile_loops, wl)->while_cond_invert));
			} else {
				RETURN_IF_ERROR (append_condition_tokens (out, head->next, goto_form && head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION));
			}
			if (is_continue) {
				RETURN_IF_ERROR (r_strbuf_append (out, ") continue;\n"));
			} else if (goto_form) {
				/* Short-circuit OR: fold consecutive same-target conditional
				 * gotos into one `if (c1 || c2 || ...) goto T`. Only across
				 * statements whose skip drops no label or block boundary. */
				u32 sj = si + 1;
				while (sj < (u32)RVecHbcTokenString_length (&function_body->statements)) {
					if (dce && dce[sj]) {
						sj++;
						continue;
					}
					HbcTokenString *ns = RVecHbcTokenString_at (&function_body->statements, sj);
					if (!ns->head || !ns->assembly) {
						break;
					}
					if ((ns->head->type != HBC_TOKEN_TYPE_JUMP_CONDITION && ns->head->type != HBC_TOKEN_TYPE_JUMP_NOT_CONDITION) ||
						jump_is_unconditional (ns->head) || jump_target_of (ns->head) != target_addr) {
						break;
					}
					u32 np = ns->assembly->original_pos;
					bool boundary = u32set_contains (&goto_labels, np) ||
						dowhile_loop_at_top (function_body, np) >= 0 || dowhile_is_back_edge (function_body, np) ||
						forin_is_continue_target (function_body, np);
					for (u32 ci = 0; ci < catch_plan_count && !boundary; ci++) {
						const StructuredCatch *p = &catch_plans[ci];
						boundary = p->try_start == np || p->try_end == np || p->catch_start == np || p->catch_end == np;
					}
					for (u32 fi = 0; fi < nf && !boundary; fi++) {
						boundary = ob.frame_starts[fi] == np || ob.frame_ends[fi] == np;
					}
					if (boundary) {
						break;
					}
					RETURN_IF_ERROR (r_strbuf_append (out, " || "));
					RETURN_IF_ERROR (append_condition_tokens (out, ns->head->next, ns->head->type == HBC_TOKEN_TYPE_JUMP_NOT_CONDITION));
					si = sj;
					sj++;
				}
				/* A conditional jump to a loop exit is a guarded `break`. */
				if (is_break) {
					RETURN_IF_ERROR (r_strbuf_append (out, ") break;\n"));
				} else {
					RETURN_IF_ERROR (r_strbuf_append (out, ") "));
					RETURN_IF_ERROR (emit_goto (out, lbl_abs));
				}
			} else {
				RETURN_IF_ERROR (r_strbuf_append (out, ") {\n"));
				/* Recover an if/else: if the then-branch ends in `goto END` and
				 * the else region [target_addr, END) stays within the enclosing
				 * block, fold it into `} else { ... }`. */
				IfElseRegion *ie = ifelse_region_at (&ob, pos, target_addr);
				u32 else_end = 0, goto_pos = 0;
				if (ie) {
					u32 outer_end = (u32)RVecIfFrame_length (&ob.if_block_stack) > 0? RVecIfFrame_at (&ob.if_block_stack, (u32)RVecIfFrame_length (&ob.if_block_stack) - 1)->end: UINT32_MAX;
					if (ie->end_addr <= outer_end && !ifelse_region_crosses (function_body, catch_plans, catch_plan_count, pos, ie->end_addr)) {
						ie->active = true;
						else_end = ie->end_addr;
						goto_pos = ie->goto_pos;
					}
				}
				IfFrame frame = if_frame (target_addr, else_end, goto_pos);
				RVecIfFrame_push_back (&ob.if_block_stack, &frame);
				state->indent_level++;
			}
			continue;
		} else if (!emitted_statement) {
			/* Emit all tokens, handling nested function expressions */
			bool first_tok = true;
			HbcTokenType prev_type = (HbcTokenType) (-1);
			for (HbcToken *t = st->head; t; t = t->next) {
				if (t->type == HBC_TOKEN_TYPE_FUNCTION_TABLE_INDEX) {
					HbcFunctionTableIndexToken *fti = (HbcFunctionTableIndexToken *)t;
					if ((fti->is_closure || fti->is_generator) && !fti->is_builtin) {
						if (!first_tok && token_needs_space (prev_type, HBC_TOKEN_TYPE_RAW)) {
							RETURN_IF_ERROR (r_strbuf_appendf (out, "%c", ' '));
						}
						if (should_inline_closure (state, fti)) {
							int saved_indent = state->indent_level;
							bool saved_inlining = state->inlining_function;
							state->inlining_function = true;
							state->inline_depth++;
							RETURN_IF_ERROR (_hbc_decompile_function (state, fti->function_id, fti->parent_environment, fti->environment_id, fti->is_closure, fti->is_generator, fti->is_async));
							state->inline_depth--;
							state->inlining_function = saved_inlining;
							state->indent_level = saved_indent;
							tail_inline_closure = true;
						} else {
							/* Reference the closure by function ID instead of inlining */
							RETURN_IF_ERROR (r_strbuf_append (out, "fn_"));
							RETURN_IF_ERROR (r_strbuf_appendf (out, "%d", (int)fti->function_id));
							tail_inline_closure = false;
						}
						first_tok = false;
						prev_type = HBC_TOKEN_TYPE_RAW;
						continue;
					}
				}
				RETURN_IF_ERROR (append_token_spaced (state, out, t, first_tok, prev_type));
				first_tok = false;
				prev_type = t->type;
				tail_inline_closure = false;
			}
		}

		/* A statement ending in an inlined closure left a trailing `}\n`; drop
		 * the newline so the `;` terminator joins it as `};` (and skip the
		 * trailing comment, which would otherwise swallow the `;`). */
		int out_len = r_strbuf_length (out);
		char *out_text = r_strbuf_get (out);
		if (tail_inline_closure && out_text && out_len > 0 && out_text[out_len - 1] == '\n') {
			out->len--;
			out_text[out->len] = 0;
		}

		/* Append r2 comment if available via callback
		 * Only check comments for statements that have assembly references,
		 * as we need the bytecode offset for the lookup. */
		if (state->options.comment_callback && asm_ref && !tail_inline_closure) {
			char *comment = state->options.comment_callback (state->options.comment_context, abs_addr);
			if (comment) {
				RETURN_IF_ERROR (r_strbuf_append (out, " // "));
				RETURN_IF_ERROR (r_strbuf_append (out, comment));
				free (comment);
			}
		}

		if (is_block_stmt) {
			RETURN_IF_ERROR (r_strbuf_append (out, "\n"));
		} else {
			RETURN_IF_ERROR (r_strbuf_append (out, ";\n"));
		}
	}

	RETURN_IF_ERROR (close_if_blocks (state, out, &ob, UINT32_MAX));

	/* Close any catch whose body runs to the end of the function (its catch_end
	 * is func_sz, so no statement triggers the normal close). */
	for (u32 ci = catch_plan_count; ci-- > 0;) {
		if (catch_plans[ci].catch_open) {
			catch_plans[ci].catch_open = false;
			RETURN_IF_ERROR (emit_close_brace (state, out));
		}
	}

	/* Flush any labels whose address sits past the last emitted statement.
	 * Skip them once output was truncated — the labels' statements were never
	 * emitted, so a wall of `loc_XXXX:;` would just be noise after the marker. */
	if (!state->output_truncated) {
		while (label_idx < goto_label_count) {
			RETURN_IF_ERROR (emit_label (out, state->options.function_base + R_VEC_START_ITER (&goto_labels.data)[label_idx], true));
			label_idx++;
		}

		/* Landing label for jumps that exit the function (target >= func_sz). */
		if (end_label_addr != UINT32_MAX) {
			RETURN_IF_ERROR (emit_label (out, state->options.function_base + end_label_addr, true));
		}
	}

	/* Closing brace for all functions (global and non-global) */
	state->indent_level--;
	if (state->options.show_offsets) {
		/* In pd:ho mode, closing brace must start with an offset */
		RETURN_IF_ERROR (r_strbuf_appendf (out, "0x%08llx: ", (unsigned long long)state->options.function_base));
	} else {
		RETURN_IF_ERROR (append_indent (out, state->indent_level));
	}
	RETURN_IF_ERROR (r_strbuf_append (out, "}\n"));

	output_buffers_fini (&ob);
	free (dce);
	free (catch_plans);
	u32set_free (&goto_labels);
	return SUCCESS_RESULT ();
}

Result _hbc_decompile_function(HermesDecompiler *state, u32 function_id, Environment *parent_environment, int environment_id, bool is_closure, bool is_generator, bool is_async) {
	if (!state || !state->hbc_reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_decompile_function args");
	}
	if (state->output_truncated) {
		return SUCCESS_RESULT ();
	}
	HBCReader *reader = state->hbc_reader;
	if (function_id >= reader->header.functionCount) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "_hbc_decompile_function bad id");
	}

	Result r = SUCCESS_RESULT ();
	bool list_initialized = false;
	bool fb_initialized = false;
	bool function_marked = false;
	ParsedInstructionList list;
	memset (&list, 0, sizeof (list));
	DecompiledFunctionBody fb;

	/* Lazily allocate recursion tracker */
	if (!state->function_in_progress && reader->header.functionCount > 0) {
		state->function_in_progress = (bool *)calloc (reader->header.functionCount, sizeof (bool));
		if (!state->function_in_progress) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate active function tracker");
		}
	}

	if (state->function_in_progress) {
		if (state->function_in_progress[function_id]) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Recursive inlining detected");
		}
		state->function_in_progress[function_id] = true;
		function_marked = true;
	}

	/* Mark function as decompiled to prevent duplicate processing */
	if (state->decompiled_functions) {
		state->decompiled_functions[function_id] = true;
	}

	/* Load bytecode either from state or from file buffer */
	if (state->hbc) {
		r = ensure_function_bytecode_loaded_from_state (state->hbc, &reader->function_headers[function_id], function_id);
	} else {
		r = ensure_function_bytecode_loaded (reader, function_id);
	}
	if (r.code != RESULT_SUCCESS) {
		goto cleanup;
	}

	/* Update function_base for current function (used for offset display) */
	state->options.function_base = reader->function_headers[function_id].offset;
	HBCISA isa = hbc_isa_getv (reader->header.version);

	r = _hbc_parse_function_bytecode (reader, function_id, &list, isa);
	if (r.code != RESULT_SUCCESS) {
		goto cleanup;
	}
	list_initialized = true;

	r = _hbc_function_body_init (&fb, function_id, &reader->function_headers[function_id], function_id == reader->header.globalCodeIndex);
	if (r.code != RESULT_SUCCESS) {
		goto cleanup;
	}
	fb_initialized = true;
	fb.parent_environment = parent_environment;
	fb.environment_id = environment_id;
	fb.is_closure = is_closure;
	fb.is_generator = is_generator;
	fb.is_async = is_async;

	/* Transfer parsed instructions into the function body */
	fb.instructions = list;
	memset (&list, 0, sizeof (list));
	list_initialized = false;

	/* Execute transformation passes (configurable via decompile options) */
	if (!state->options.skip_pass1_metadata) {
		r = _hbc_pass1_set_metadata (state, &fb);
	}
	if (r.code == RESULT_SUCCESS && !state->options.skip_pass2_transform) {
		r = _hbc_pass2_transform_code (state, &fb);
	}
	if (r.code == RESULT_SUCCESS && !state->options.skip_pass3_forin) {
		r = _hbc_pass3_parse_forin_loops (state, &fb);
	}
	if (r.code == RESULT_SUCCESS && !state->options.skip_pass4_closure) {
		r = _hbc_pass4_name_closure_vars (state, &fb);
	}
	if (r.code == RESULT_SUCCESS) {
		r = _hbc_output_code (state, &fb);
	}

cleanup:
	if (fb_initialized) {
		_hbc_function_body_cleanup (&fb);
	}
	if (list_initialized) {
		_hbc_parsed_instruction_list_free (&list);
	}
	if (function_marked && state->function_in_progress) {
		state->function_in_progress[function_id] = false;
	}
	return r;
}

/* removed old stubs (replaced above with real implementations) */
