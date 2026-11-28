/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#ifndef LIBHBC_DECOMPILER_H
#define LIBHBC_DECOMPILER_H

#include <hbc/common.h>
#include <hbc/parser.h>
#include <hbc/bytecode.h>
#include <hbc/hbc.h>
#include <hbc/decompilation/literals.h>
#include <hbc/decompilation/token.h>
#include <r_vec.h>
#include <sdb/ht_uu.h>

/* Forward declaration */
struct Environment;
typedef struct Environment Environment;

struct BasicBlock;
typedef struct BasicBlock BasicBlock;

typedef struct DowhileLoop {
	u32 top;
	u32 back_edge;
	u32 guard_pos;
	u32 exit_addr;
	bool promoted;
	/* For a materialized guard (`r=cmp; if (r){do}while (cmp)`), the while
	 * header renders this condition instead of the guard register. NULL when
	 * the guard already spells the condition (fused compare-jump). */
	void *while_cond;
	bool while_cond_invert;
} DowhileLoop;

typedef struct ForeverLoop {
	u32 top;
	u32 exit;
} ForeverLoop;

R_VEC_TYPE(RVecHBCU32, u32)
R_VEC_TYPE(RVecBasicBlockPtr, BasicBlock *)
R_VEC_TYPE(RVecEnvironmentPtr, Environment *)
R_VEC_TYPE(RVecDowhileLoop, DowhileLoop)
R_VEC_TYPE(RVecForeverLoop, ForeverLoop)
R_VEC_TYPE(RVecHbcTokenString, HbcTokenString)

/* Forward declaration */
struct DecompiledFunctionBody;
typedef struct DecompiledFunctionBody DecompiledFunctionBody;

/* Basic block for control flow */
struct BasicBlock {
	u32 start_address;
	u32 end_address;
	bool may_be_cycling_anchor;
	bool may_be_cycling_target;
	bool is_unconditional_throw_anchor;
	bool is_unconditional_return_end;
	bool is_unconditional_jump_anchor;
	bool is_yield_action_anchor;
	bool is_conditional_jump_anchor;
	bool is_switch_action_anchor;
	ParsedInstruction *anchor_instruction;
	RVecHBCU32 jump_targets;
	bool stay_visible;

	/* Control flow graph */
	RVecBasicBlockPtr child_nodes;
	RVecBasicBlockPtr parent_nodes;
	RVecBasicBlockPtr error_handling_child_nodes;
	RVecBasicBlockPtr error_handling_parent_nodes;
};

/* Environment for closure variable handling */
struct Environment {
	Environment *parent_environment;
	int nesting_quantity;
	char **slot_index_to_varname;
	int var_count;
	int slot_capacity;
	/* >=0: synthetic stand-in for a get_environment captured scope at this
	 * nesting level (used when the real parent chain is unknown, i.e. the
	 * function is decompiled standalone). -1: a real created environment. */
	int captured_level;
};

/* Address to strings mapping */
typedef struct {
	u32 address;
	char **labels;
	u32 label_count;
} AddressLabels;

/* Decompiled code nesting frame (e.g. for..in loop body scope) */
typedef struct NestedFrame {
	u32 start_address;
	u32 end_address;
} NestedFrame;

R_VEC_TYPE(RVecNestedFrame, NestedFrame)

/* Function body decompilation state */
struct DecompiledFunctionBody {
	bool is_global;
	char *function_name;
	u32 function_id;
	FunctionHeader *function_object;
	ExceptionHandlerInfo *exc_handlers;
	u32 exc_handlers_count;

	/* Control flow data */
	AddressLabels *try_starts; /* Map from address to list of strings */
	u32 try_starts_count;
	AddressLabels *try_ends; /* Map from address to list of strings */
	u32 try_ends_count;
	AddressLabels *catch_targets; /* Map from address to list of strings */
	u32 catch_targets_count;

	ParsedInstruction **jump_anchors; /* Map from address to instruction */
	u32 jump_anchors_count;
	ParsedInstruction **ret_anchors; /* Map from address to instruction */
	u32 ret_anchors_count;
	ParsedInstruction **throw_anchors; /* Map from address to instruction */
	u32 throw_anchors_count;

	RVecHBCU32 jump_targets;

	/* Function flags */
	bool is_closure;
	bool is_async;
	bool is_generator;

	/* Closure variable naming */
	Environment *parent_environment;
	int environment_id;
	Environment **local_items; /* Map from env_register to Environment */
	u32 local_items_count;
	u32 local_items_capacity;
	RVecEnvironmentPtr owned_environments;

	/* Control flow structures */
	RVecBasicBlockPtr basic_blocks;

	/* Decompiled-code nesting frames */
	RVecNestedFrame nested_frames;

	/* for-in / loop top addresses: a jump here is a `continue`, not a `goto`,
	 * and the address gets no label (the loop body brace stands in). */
	RVecHBCU32 forin_continue_targets;

	/* do-while loops: `do {` opens at `top`, `} while (cond);` replaces the
	 * back-edge conditional jump at `back_edge`. When an entry guard at
	 * `guard_pos` (jumping to `exit_addr`) tests the same condition, the loop is
	 * `promoted` to `while (cond) {` (guard + do/while folded into one header). */
	RVecDowhileLoop dowhile_loops;

	/* Infinite loops: a backward unconditional `goto top` is the back-edge of a
	 * `for (;;) {` opened at `top`; the enclosing if's false path exits at
	 * `exit`, where a `break;` and the loop close are emitted. */
	RVecForeverLoop forever_loops;

	/* Generated code */
	RVecHbcTokenString statements;

	/* Parsed instructions */
	ParsedInstructionList instructions;
};

typedef struct {
	size_t position;
	size_t length;
	u32 offset;
	u32 count;
	bool shared;
} ArrayLiteralUse;

R_VEC_TYPE(RVecArrayLiteralUse, ArrayLiteralUse)

/* Main decompiler state */
typedef struct HermesDecompiler {
	char *input_file;
	char *output_file;
	HBCReader *hbc_reader;
	HBC *hbc; /* Use HBC for direct file I/O */
	u32 *calldirect_function_ids;
	u32 calldirect_function_ids_count;
	u32 calldirect_function_ids_capacity;
	bool *decompiled_functions; /* Track which functions have been decompiled */
	bool *function_in_progress; /* Track functions currently on the emit stack */
	int indent_level;
	bool inlining_function; /* True when outputting a nested function inline */
	int inline_depth; /* Current nesting depth of inlined closures */
	bool output_truncated; /* Sticky flag: budget exceeded; stop emitting new content */
	bool truncation_marker_emitted; /* Sticky flag: the truncation comment was already written */
	HBCDecompOptions options;
	LiteralsPrettyPolicy literal_policy;
	HtUU *array_uses;
	RVecArrayLiteralUse first_array_uses;
	size_t replaced_array_bytes;
	RStrBuf array_definitions;
	RStrBuf output;
} HermesDecompiler;

/* Function declarations */
Result _hbc_decompiler_init(HermesDecompiler *decompiler);
Result _hbc_decompiler_init_with_state(HermesDecompiler *decompiler, HBC *hbc);
Result _hbc_decompiler_cleanup(HermesDecompiler *decompiler);
/* High-level entry points */
Result _hbc_decompile_file(const char *input_file, const char *output_file, LiteralsPrettyPolicy policy, bool suppress_comments);
/* Buffer-based APIs used by hermesdec library */
Result _hbc_decompile_all_to_buffer(HBCReader *reader, HBCDecompOptions options, RStrBuf *out);
Result _hbc_decompile_all_with_state(HBC *hbc, HBCDecompOptions options, RStrBuf *out);
Result _hbc_decompile_function_to_buffer(HBCReader *reader, u32 function_id, HBCDecompOptions options, RStrBuf *out);
Result _hbc_decompile_function_with_state(HBC *hbc, u32 function_id, HBCDecompOptions options, RStrBuf *out);
Result _hbc_decompile_function(HermesDecompiler *state, u32 function_id, Environment *parent_environment, int environment_id, bool is_closure, bool is_generator, bool is_async);

/* Transformation passes */
Result _hbc_pass1_set_metadata(HermesDecompiler *state, DecompiledFunctionBody *function_body);
Result _hbc_pass2_transform_code(HermesDecompiler *state, DecompiledFunctionBody *function_body);
Result _hbc_pass3_parse_forin_loops(HermesDecompiler *state, DecompiledFunctionBody *function_body);
Result _hbc_pass4_name_closure_vars(HermesDecompiler *state, DecompiledFunctionBody *function_body);
Result _hbc_output_code(HermesDecompiler *state, DecompiledFunctionBody *function_body);

/* Helper functions */
Result _hbc_function_body_init(DecompiledFunctionBody *body, u32 function_id, FunctionHeader *function_object, bool is_global);
void _hbc_function_body_cleanup(DecompiledFunctionBody *body);
Result _hbc_add_jump_target(DecompiledFunctionBody *body, u32 address);
Result _hbc_create_basic_block(DecompiledFunctionBody *body, u32 start_address, u32 end_address);

/* Internal: build CFG and anchors for a function */
Result _hbc_build_control_flow_graph(HBCReader *reader, u32 function_id, ParsedInstructionList *list, DecompiledFunctionBody *out_body);

#endif /* LIBHBC_DECOMPILER_H */
