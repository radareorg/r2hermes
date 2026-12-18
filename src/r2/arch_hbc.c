/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#include <r_anal.h>
#include <hbc/hbc.h>
#include <hbc/literals.h>
#include <hbc/opcodes.h>
#include <hbc/bytecode.h>
#include <hbc/parser.h>

#define MAX_OP_SIZE 32
#define HBC_VADDR_BASE 0x10000000
#ifndef R_ARCH_SYNTAX_CAMEL
#define R_ARCH_SYNTAX_CAMEL 6
#endif

typedef struct {
	u32 offset;
	u32 size;
	u32 frame_size;
} HermesFunctionFrame;

typedef struct {
	ut32 bytecode_version; /* cached effective HBC bytecode version */
	HBC *hbc; /* Hermes state for direct access */
	HermesFunctionFrame *function_frames;
	u32 function_frame_count;
	u32 string_count;
	u32 overflow_string_count;
	const void *small_string_table;
	const void *overflow_string_table;
	u64 string_storage_offset;
} HermesArchSession;

static int function_frame_cmp(const void *a, const void *b) {
	const HermesFunctionFrame *fa = (const HermesFunctionFrame *)a;
	const HermesFunctionFrame *fb = (const HermesFunctionFrame *)b;
	return fa->offset < fb->offset? -1: fa->offset > fb->offset;
}

static ut32 parse_cpu_version(const char *cpu) {
	if (!cpu || !*cpu) {
		return 0;
	}
	const char *p = cpu;
	if (p[0] != 'v') {
		return 0;
	}
	unsigned long v = strtoul (p + 1, NULL, 10);
	return v > 0 && v <= UT32_MAX? (ut32)v: 0;
}

static ut32 detect_version_from_bin(RArchSession *s) {
	if (!s || !s->arch || !s->arch->binb.bin) {
		return 0;
	}
	RBin *bin = s->arch->binb.bin;
	RBinInfo *bi = r_bin_get_info (bin);
	if (bi && bi->cpu && *bi->cpu) {
		/* cpu holds the version string set by bin plugin */
		ut32 v = parse_cpu_version (bi->cpu);
		if (v > 0) {
			return v;
		}
	}
	return 0;
}

static ut32 detect_version(RArchSession *s) {
	ut32 v = parse_cpu_version (s && s->config? s->config->cpu: NULL);
	if (v > 0) {
		return v;
	}
	v = detect_version_from_bin (s);
	return v > 0? v: 96; /* sane default */
}

#include "esil.inc.c"

static bool load_string_tables(HermesArchSession *hs, RArchSession *s) {
	if (!hs || !s || !s->arch || !s->arch->binb.bin) {
		return false;
	}

	RBin *bin = s->arch->binb.bin;
	RBinFile *bf = r_bin_cur (bin);
	RBinInfo *bi = r_bin_get_info (bin);
	// prefer the loaded buffer: the bin may come from memory, not a file path
	Result res = (bf && bf->buf)? hbc_open_from_rbuffer (bf->buf, &hs->hbc)
		: (bi && bi->file)? hbc_open (bi->file, &hs->hbc)
		: ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "No hbc source");
	if (res.code != RESULT_SUCCESS) {
		return false;
	}

	/* If we can, get the file header to determine exact bytecode version */
	HBCHeader hh;
	res = hbc_get_header (hs->hbc, &hh);
	if (res.code != RESULT_SUCCESS) {
		return false;
	}
	hs->bytecode_version = hh.version;

	const u32 function_count = hbc_function_count (hs->hbc);
	hs->function_frames = R_NEWS0 (HermesFunctionFrame, function_count);
	if (function_count && !hs->function_frames) {
		return false;
	}
	for (u32 i = 0; i < function_count; i++) {
		HBCFunc fi = { 0 };
		u32 frame_size = 0;
		if (hbc_get_function_info (hs->hbc, i, &fi).code == RESULT_SUCCESS && fi.size &&
			hbc_get_function_frame_size (hs->hbc, i, &frame_size).code == RESULT_SUCCESS) {
			HermesFunctionFrame *frame = &hs->function_frames[hs->function_frame_count++];
			frame->offset = fi.offset;
			frame->size = fi.size;
			frame->frame_size = frame_size;
		}
	}
	qsort (hs->function_frames, hs->function_frame_count, sizeof (HermesFunctionFrame), function_frame_cmp);

	/* Get string count */
	hs->string_count = hbc_string_count (hs->hbc);

	/* Extract string tables using the API */
	HBCStrs tables;
	res = hbc_get_string_tables (hs->hbc, &tables);
	if (res.code != RESULT_SUCCESS) {
		return false;
	}
	hs->string_count = tables.string_count;
	hs->overflow_string_count = tables.overflow_string_count;
	hs->small_string_table = tables.small_string_table;
	hs->overflow_string_table = tables.overflow_string_table;
	hs->string_storage_offset = tables.string_storage_offset;

	return true;
}

static bool opcode_is_conditional(u8 opcode) {
	switch (opcode) {
	case OP_JmpTrue:
	case OP_JmpTrueLong:
	case OP_JmpFalse:
	case OP_JmpFalseLong:
	case OP_JmpUndefined:
	case OP_JmpUndefinedLong:
		return true;
	case OP_SaveGenerator:
	case OP_SaveGeneratorLong:
		return true;
	default:
		/* Relational and equality conditional jumps occupy 152..191 */
		if (opcode >= OP_JLess && opcode <= OP_JStrictNotEqualLong) {
			return true;
		}
		break;
	}
	return false;
}

/* Return the register-frame size for the function containing addr. The cached
 * intervals are sorted by bytecode offset, so this stays logarithmic even for
 * large React Native bundles with thousands of functions. */
static bool function_frame_size(HermesArchSession *hs, ut64 addr, ut32 *frame_size) {
	if (!hs || !hs->function_frames || !frame_size) {
		return false;
	}
	const ut64 file_addr = addr >= HBC_VADDR_BASE? addr - HBC_VADDR_BASE: addr;
	u32 lo = 0;
	u32 hi = hs->function_frame_count;
	while (lo < hi) {
		const u32 mid = lo + (hi - lo) / 2;
		if ((ut64)hs->function_frames[mid].offset <= file_addr) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	if (!lo) {
		return false;
	}
	/* Multiple deduplicated function-table entries may share the body. */
	const u32 candidate_offset = hs->function_frames[lo - 1].offset;
	u32 candidate_frame_size = 0;
	for (u32 i = lo; i > 0; i--) {
		const HermesFunctionFrame *frame = &hs->function_frames[i - 1];
		if (frame->offset != candidate_offset) {
			break;
		}
		if (file_addr < (ut64)frame->offset + frame->size) {
			candidate_frame_size = R_MAX (candidate_frame_size, frame->frame_size);
		}
	}
	*frame_size = candidate_frame_size;
	return candidate_frame_size > 0;
}

static bool implicit_call_arg_count(ut8 opcode, const ut32 values[6], ut32 *argc) {
	switch (opcode) {
	case OP_Call:
	case OP_CallLong:
	case OP_Construct:
	case OP_ConstructLong:
		*argc = values[2];
		return true;
	case OP_CallDirect:
	case OP_CallDirectLongIndex:
		*argc = values[1];
		return true;
	case OP_CallBuiltin:
	case OP_CallBuiltinLong:
		*argc = values[2];
		return true;
	default:
		return false;
	}
}

/* Append the implicit call-frame window after the encoded operands. Hermes
 * counts `this` in argc and stores it plus source arguments immediately below
 * the six reserved frame-header registers. */
static void append_call_args(PJ *pj, HermesArchSession *hs, ut64 addr, ut8 opcode, const ut32 values[6]) {
	ut32 argc = 0;
	ut32 frame_size = 0;
	if (!pj || !implicit_call_arg_count (opcode, values, &argc) || !argc ||
		!function_frame_size (hs, addr, &frame_size)) {
		return;
	}
	const st64 base = (st64)frame_size - 1 - HBC_CALL_FRAME_RESERVED;
	if (base < 0 || argc > (ut32) (base + 1)) {
		return;
	}
	for (ut32 i = 0; i < argc; i++) {
		char reg[16];
		snprintf (reg, sizeof (reg), "r%" PFMT64d, base - i);
		pj_o (pj);
		pj_ks (pj, "type", "reg");
		pj_ks (pj, "value", reg);
		pj_kb (pj, "implicit", true);
		pj_ks (pj, "kind", i? "call_arg": "call_this");
		if (i) {
			pj_kn (pj, "index", i - 1);
		}
		pj_end (pj);
	}
}

static void parse_operands(RAnalOp *op, const ut8 *bytes, ut32 size, ut8 opcode, ut8 canonical_opcode, HermesArchSession *hs, RArchDecodeMask mask) {
	HBCISA isa = hbc_isa_getv (hs->bytecode_version);
	const Instruction *inst_set = isa.instructions;
	if (!inst_set || opcode >= isa.count) {
		return;
	}

	const Instruction *inst = &inst_set[opcode];
	PJ *pj = NULL;
	if (mask & R_ARCH_OP_MASK_OPEX) {
		pj = pj_new ();
		if (pj) {
			pj_o (pj);
			pj_ka (pj, "operands");
		}
	}

	size_t pos = 1; /* Skip opcode byte */
	ut32 values[6] = { 0 };

	for (int i = 0; i < 6 && inst->operands[i].operand_type != OPERAND_TYPE_NONE; i++) {
		if (pos >= size) {
			break;
		}

		const InstructionOperand *operand = &inst->operands[i];
		ut32 value = 0;
		double double_value = 0.0;
		bool valid = false;
		switch (inst->operands[i].operand_type) {
		case OPERAND_TYPE_REG8:
		case OPERAND_TYPE_UINT8:
		case OPERAND_TYPE_ADDR8:
			if (pos + 1 <= size) {
				value = bytes[pos];
				pos += 1;
				valid = true;
			}
			break;
		case OPERAND_TYPE_UINT16:
			if (pos + 2 <= size) {
				value = r_read_le16 (bytes + pos);
				pos += 2;
				valid = true;
			}
			break;
		case OPERAND_TYPE_REG32:
		case OPERAND_TYPE_UINT32:
		case OPERAND_TYPE_ADDR32:
		case OPERAND_TYPE_IMM32:
			if (pos + 4 <= size) {
				value = r_read_le32 (bytes + pos);
				pos += 4;
				valid = true;
			}
			break;
		case OPERAND_TYPE_DOUBLE:
			if (pos + 8 <= size) {
				ut64 bits = r_read_le64 (bytes + pos);
				memcpy (&double_value, &bits, sizeof (double_value));
				pos += 8;
				valid = true;
			}
			break;
		case OPERAND_TYPE_NONE:
		default:
			break;
		}
		if (!valid) {
			break;
		}
		values[i] = value;

		ut64 ref_addr = UT64_MAX;
		ut64 string_byte_length = UT64_MAX;
		/* Resolve IDs without replacing their raw values in OPEX. */
		if (operand->operand_meaning == OPERAND_MEANING_STRING_ID) {
			ut32 string_id = value;
			if (string_id < hs->string_count && hs->hbc) {
				HBCStringMeta meta;
				Result meta_result = hbc_get_string_meta (hs->hbc, string_id, &meta);
				if (meta_result.code == RESULT_SUCCESS) {
					ref_addr = HBC_VADDR_BASE + meta.offset;
					op->ptr = (st64)ref_addr;
					string_byte_length = meta.isUTF16? (ut64)meta.length * 2: meta.length;
					/* Expose the string byte length (size of the pointed
					 * contents) so the disassembler caps r2's string read and
					 * picks the right flag among overlapping, non-null-terminated
					 * Hermes strings that share this storage offset. */
					op->ptrsize = (int)string_byte_length;
				}
			}
		} else if (operand->operand_meaning == OPERAND_MEANING_FUNCTION_ID) {
			ut32 function_id = value;
			if (hs->hbc) {
				HBCFunc fi;
				Result func_result = hbc_get_function_info (hs->hbc, function_id, &fi);
				if (func_result.code == RESULT_SUCCESS) {
					ref_addr = HBC_VADDR_BASE + fi.offset;
					op->ptr = (st64)ref_addr;
				}
			}
		}

		if (pj) {
			pj_o (pj);
			if (operand->operand_type == OPERAND_TYPE_REG8 || operand->operand_type == OPERAND_TYPE_REG32) {
				char reg[16];
				snprintf (reg, sizeof (reg), "r%u", value);
				pj_ks (pj, "type", "reg");
				pj_ks (pj, "value", reg);
			} else {
				pj_ks (pj, "type", "imm");
				if (operand->operand_type == OPERAND_TYPE_DOUBLE) {
					pj_kd (pj, "value", double_value);
				} else if (operand->operand_meaning != OPERAND_MEANING_NONE) {
					pj_kn (pj, "value", value);
				} else if (operand->operand_type == OPERAND_TYPE_ADDR8) {
					pj_kN (pj, "value", (st8)value);
				} else if (operand->operand_type == OPERAND_TYPE_ADDR32 || operand->operand_type == OPERAND_TYPE_IMM32) {
					pj_kN (pj, "value", (st32)value);
				} else {
					pj_kn (pj, "value", value);
				}
			}
			if (operand->operand_meaning != OPERAND_MEANING_NONE) {
				pj_ks (pj, "kind", hbc_operand_name (operand));
			}
			if (ref_addr != UT64_MAX) {
				pj_kn (pj, "address", ref_addr);
			}
			if (string_byte_length != UT64_MAX) {
				/* Unlike RAnalOp.ptrsize, OPEX can represent a known empty
				 * string without conflating its zero length with "unset". */
				pj_kn (pj, "byte_length", string_byte_length);
			}
			pj_end (pj);
		}
	}

	if (pj) {
		append_call_args (pj, hs, op->addr, canonical_opcode, values);
		pj_end (pj); /* operands */
		pj_end (pj);
		r_strbuf_set (&op->opex, pj_string (pj));
		pj_free (pj);
	}
}

/* SwitchImm stores instruction-relative deltas in a 4-byte aligned table
 * outside the instruction stream. Publish the decoded cases through the
 * standard switch_op interface so r2 analysis and external decompilers receive
 * the same control-flow facts as libhbc's built-in decompiler. */
static bool decode_switch_op(RArchSession *s, RAnalOp *op) {
	if (!s || !s->arch || !op || !op->bytes || op->size < 18) {
		return false;
	}
	const ut32 table_delta = r_read_le32 (op->bytes + 2);
	const st32 default_delta = (st32)r_read_le32 (op->bytes + 6);
	const st32 min_val = (st32)r_read_le32 (op->bytes + 10);
	const st32 max_val = (st32)r_read_le32 (op->bytes + 14);
	const st64 amount64 = (st64)max_val - min_val + 1;
	if (amount64 <= 0 || amount64 > UT16_MAX) {
		return false;
	}

	const ut32 amount = (ut32)amount64;
	const ut64 unaligned_table = op->addr + table_delta;
	if (unaligned_table < op->addr) {
		return false;
	}
	const ut64 table_addr = R_ROUND (unaligned_table, 4);
	const ut64 default_target = op->addr + default_delta;
	RBin *bin = s->arch->binb.bin;
	if (!bin || !bin->iob.read_at) {
		return false;
	}

	const int table_size = (int)amount * 4;
	ut8 *table = malloc (table_size);
	if (!table) {
		return false;
	}
	if (!bin->iob.read_at (bin->iob.io, table_addr, table, table_size)) {
		free (table);
		return false;
	}

	op->switch_op = r_anal_switch_op_new (op->addr, (ut64) (st64)min_val, (ut64) (st64)max_val, default_target);
	if (!op->switch_op) {
		free (table);
		return false;
	}
#if R2_ABIVERSION >= 33
	op->switch_op->daddr = table_addr;
	op->switch_op->dsize = 4;
	op->switch_op->amount = amount;
#endif
	for (ut32 i = 0; i < amount; i++) {
		const st32 delta = (st32)r_read_le32 (table + i * 4);
		const ut64 target = op->addr + delta;
		if (target != default_target) {
			r_anal_switch_op_add_case (op->switch_op, table_addr + i * 4, (ut64) (st64)min_val + i, target);
		}
	}
	free (table);
	op->fail = default_target;
	op->eob = true;
	return true;
}

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	R_RETURN_VAL_IF_FAIL (s && op, false);

	if (!op->bytes) {
		return false;
	}

	HermesArchSession *hs = (HermesArchSession *)s->data;
	if (!hs) {
		return false;
	}

	hs->bytecode_version = detect_version (s);

	/* Load string tables if not already loaded */
	if (!hs->hbc) {
		load_string_tables (hs, s);
		hs->bytecode_version = detect_version (s);
	}

	/* Build decode context */
	HBCStrs string_tables = {
		.string_count = hs->string_count,
		.overflow_string_count = hs->overflow_string_count,
		.small_string_table = hs->small_string_table,
		.overflow_string_table = hs->overflow_string_table,
		.string_storage_offset = hs->string_storage_offset
	};
	bool camel = s->config && s->config->syntax == R_ARCH_SYNTAX_CAMEL;
	HBCDecodeCtx ctx = {
		.bytes = op->bytes,
		.len = MAX_OP_SIZE,
		.pc = op->addr,
		.bytecode_version = hs->bytecode_version,
		.asm_syntax = true,
		.resolve_string_ids = true,
		.string_tables = &string_tables,
		.hbc = hs->hbc,
};
	/* The core plugin stores this setting in the session's bin database.
	 * The two plugins may be linked against separate copies of libhbc. */
	RBin *bin = s->arch->binb.bin;
	ctx.build_objects = (mask & R_ARCH_OP_MASK_DISASM) && bin &&
		sdb_bool_get (bin->sdb, "r2hermes.inline_buffer_literals", NULL);

	HBCInsnInfo sinfo;
	if (hbc_dec (&ctx, &sinfo).code != RESULT_SUCCESS) {
		return false;
	}

	/* asm.syntax=camel → convert snake_case mnemonic to CamelCase */
	if (camel && sinfo.text) {
		char *camel_text = r_str_snake_to_camel (sinfo.text);
		if (camel_text) {
			free (sinfo.text);
			sinfo.text = camel_text;
		}
	}
	op->mnemonic = sinfo.text? sinfo.text: strdup ("unk");
	op->size = sinfo.size? sinfo.size: 1;
	op->type = R_ANAL_OP_TYPE_UNK;
	op->family = R_ANAL_OP_FAMILY_CPU;

	/* Parse structured operands and set ptr for string/function references. */
	parse_operands (op, op->bytes, op->size, sinfo.opcode, sinfo.canonical_opcode, hs, mask);

	if (mask & R_ARCH_OP_MASK_ESIL && sinfo.text) {
		set_esil (op, op->bytes, op->addr);
	}

	const u8 opc = sinfo.canonical_opcode;

	if (opc == OP_Ret) {
		op->type = R_ANAL_OP_TYPE_RET;
		return true;
	}

	if (opcode_is_conditional (opc)) {
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = sinfo.jump_target;
		op->fail = op->addr + op->size;
		return true;
	}

	/* SaveGenerator instructions are conditional branches, not calls */
	if (opc == OP_SaveGenerator || opc == OP_SaveGeneratorLong) {
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = sinfo.jump_target;
		op->fail = op->addr + op->size;
		return true;
	}

	if (sinfo.is_jump) {
		op->type = R_ANAL_OP_TYPE_JMP;
	}

	if (opc == OP_Jmp || opc == OP_JmpLong) {
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = sinfo.jump_target;
		return true;
	}

	if (sinfo.is_call) {
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = sinfo.jump_target;
		if (!op->jump && op->ptr) {
			op->jump = op->ptr;
		}
		op->fail = op->addr + op->size;
		return true;
	}

	switch (opc) {
	/* Arithmetic operations */
	case OP_Add:
	case OP_AddN:
	case OP_Add32:
	case OP_AddEmptyString:
	case OP_Inc:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case OP_Sub:
	case OP_SubN:
	case OP_Sub32:
	case OP_Dec:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case OP_Mul:
	case OP_MulN:
	case OP_Mul32:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case OP_Div:
	case OP_DivN:
	case OP_Divi32:
	case OP_Divu32:
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case OP_Mod:
		op->type = R_ANAL_OP_TYPE_MOD;
		break;
	/* Bitwise operations */
	case OP_BitAnd:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case OP_BitOr:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case OP_BitXor:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case OP_BitNot:
	case OP_Not:
	case OP_Negate:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case OP_LShift:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case OP_RShift:
	case OP_URshift:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	/* Move operations */
	case OP_Mov:
	case OP_MovLong:
	case OP_Catch:
	case OP_SelectObject:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	/* Load operations */
	case OP_Loadi8:
	case OP_Loadu8:
	case OP_Loadi16:
	case OP_Loadu16:
	case OP_Loadi32:
	case OP_Loadu32:
	case OP_GetById:
	case OP_GetByIdLong:
	case OP_GetByIdShort:
	case OP_GetByVal:
	case OP_TryGetById:
	case OP_TryGetByIdLong:
	case OP_LoadFromEnvironment:
	case OP_LoadFromEnvironmentL:
	case OP_GetEnvironment:
	case OP_LoadParam:
	case OP_LoadParamLong:
	case OP_LoadConstUInt8:
	case OP_LoadConstInt:
	case OP_LoadConstDouble:
	case OP_LoadConstBigInt:
	case OP_LoadConstBigIntLongIndex:
	case OP_LoadConstString:
	case OP_LoadConstStringLongIndex:
	case OP_LoadConstEmpty:
	case OP_LoadConstUndefined:
	case OP_LoadConstNull:
	case OP_LoadConstTrue:
	case OP_LoadConstFalse:
	case OP_LoadConstZero:
	case OP_LoadThisNS:
	case OP_GetBuiltinClosure:
	case OP_GetGlobalObject:
	case OP_GetNewTarget:
	case OP_GetArgumentsPropByVal:
	case OP_GetArgumentsLength:
	case OP_GetPNameList:
	case OP_GetNextPName:
	case OP_IteratorBegin:
	case OP_IteratorNext:
	case OP_IteratorClose:
	case OP_ReifyArguments:
		op->type = R_ANAL_OP_TYPE_LOAD;
		break;
	/* Store operations */
	case OP_Store8:
	case OP_Store16:
	case OP_Store32:
	case OP_PutById:
	case OP_PutByIdLong:
	case OP_PutByVal:
	case OP_TryPutById:
	case OP_TryPutByIdLong:
	case OP_PutNewOwnById:
	case OP_PutNewOwnByIdLong:
	case OP_PutNewOwnByIdShort:
	case OP_PutNewOwnNEById:
	case OP_PutNewOwnNEByIdLong:
	case OP_PutOwnByIndex:
	case OP_PutOwnByIndexL:
	case OP_PutOwnByVal:
	case OP_PutOwnGetterSetterByVal:
	case OP_StoreToEnvironment:
	case OP_StoreToEnvironmentL:
	case OP_StoreNPToEnvironment:
	case OP_StoreNPToEnvironmentL:
	case OP_CreateEnvironment:
	case OP_CreateInnerEnvironment:
	case OP_DeclareGlobalVar:
	case OP_ThrowIfHasRestrictedGlobalProperty:
	case OP_DelById:
	case OP_DelByIdLong:
	case OP_DelByVal:
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	/* Comparison operations */
	case OP_Eq:
	case OP_StrictEq:
	case OP_Neq:
	case OP_StrictNeq:
	case OP_Less:
	case OP_Greater:
	case OP_LessEq:
	case OP_GreaterEq:
	case OP_IsIn:
	case OP_InstanceOf:
	case OP_TypeOf:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	/* Object/Array creation */
	case OP_NewObject:
	case OP_NewObjectWithParent:
	case OP_NewObjectWithBuffer:
	case OP_NewObjectWithBufferLong:
	case OP_NewArray:
	case OP_NewArrayWithBuffer:
	case OP_NewArrayWithBufferLong:
	case OP_CreateClosure:
	case OP_CreateClosureLongIndex:
	case OP_CreateGeneratorClosure:
	case OP_CreateGeneratorClosureLongIndex:
	case OP_CreateAsyncClosure:
	case OP_CreateAsyncClosureLongIndex:
	case OP_CreateGenerator:
	case OP_CreateGeneratorLongIndex:
	case OP_CreateThis:
	case OP_CreateRegExp:
		op->type = R_ANAL_OP_TYPE_NEW;
		break;
	/* Type conversion operations */
	case OP_ToNumber:
	case OP_ToNumeric:
	case OP_ToInt32:
	case OP_CoerceThisNS:
		op->type = R_ANAL_OP_TYPE_CAST;
		break;
	/* Switch operations */
	case OP_SwitchImm:
		op->type = R_ANAL_OP_TYPE_SWITCH;
		decode_switch_op (s, op);
		break;
	/* Special operations */
	case OP_Unreachable:
		op->type = R_ANAL_OP_TYPE_ILL;
		break;
	case OP_Throw:
	case OP_ThrowIfEmpty:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	case OP_Debugger:
		op->type = R_ANAL_OP_TYPE_DEBUG;
		break;
	case OP_AsyncBreakCheck:
	case OP_ProfilePoint:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case OP_StartGenerator:
	case OP_ResumeGenerator:
	case OP_CompleteGenerator:
	case OP_DirectEval:
		op->type = R_ANAL_OP_TYPE_CALL;
		break;
	default:
		break;
	}
	return true;
}

static int archinfo(RArchSession *s, ut32 q) {
	(void)s;
	switch (q) {
	case R_ARCH_INFO_CODE_ALIGN:
		return 1;
	case R_ARCH_INFO_ISVM:
		return R_ARCH_INFO_ISVM;
	case R_ARCH_INFO_MAXOP_SIZE:
		return MAX_OP_SIZE;
	case R_ARCH_INFO_INVOP_SIZE:
		return 1;
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	}
	return 0;
}

static char *mnemonics(RArchSession *s, int id, bool json) {
	HermesArchSession *hs = s? (HermesArchSession *)s->data: NULL;
	ut32 version = detect_version (s);
	if (hs) {
		hs->bytecode_version = version;
	}
	HBCISA isa = hbc_isa_getv (version);
	if (!isa.instructions || isa.count == 0) {
		return NULL;
	}
	if (id >= 0) {
		if ((u32)id >= isa.count || !isa.instructions[id].name) {
			return NULL;
		}
		return strdup (isa.instructions[id].name);
	}
	/* id == -1: return all mnemonics */
	RStrBuf *sb = r_strbuf_new ("");
	for (u32 i = 0; i < isa.count; i++) {
		if (!isa.instructions[i].name) {
			continue;
		}
		if (json) {
			r_strbuf_appendf (sb, "%s\"%s\"", i? ",": "[", isa.instructions[i].name);
		} else {
			r_strbuf_appendf (sb, "%s\n", isa.instructions[i].name);
		}
	}
	if (json) {
		r_strbuf_append (sb, "]");
	}
	return r_strbuf_drain (sb);
}

static bool encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	(void)mask;
	R_RETURN_VAL_IF_FAIL (s && op, false);

	HermesArchSession *hs = (HermesArchSession *)s->data;
	if (!hs || !op->mnemonic) {
		return false;
	}

	hs->bytecode_version = detect_version (s);

	const char *asm_line = op->mnemonic;

	/* Conservative buffer for a single instruction */
	ut8 tmp[MAX_OP_SIZE];
	size_t written = 0;

	HBCEncBuf outbuf = { .buffer = tmp, .buffer_size = sizeof (tmp), .bytes_written = 0 };
	Result res = hbc_enc (
		asm_line,
		hs->bytecode_version,
		&outbuf);
	written = outbuf.bytes_written;
	if (res.code != RESULT_SUCCESS || written == 0 || written > sizeof (tmp)) {
		return false;
	}

	/* Store into op */
	free (op->bytes);
	op->bytes = (ut8 *)malloc (written);
	if (!op->bytes) {
		op->size = 0;
		return false;
	}
	memcpy (op->bytes, tmp, written);
	op->size = (int)written;
	return true;
}

static bool init(RArchSession *s) {
	R_RETURN_VAL_IF_FAIL (s, false);
	s->data = R_NEW0 (HermesArchSession);
	HermesArchSession *hs = (HermesArchSession *)s->data;
	hs->bytecode_version = 0;
	return true;
}

static bool fini(RArchSession *s) {
	if (!s) {
		return false;
	}
	HermesArchSession *hs = (HermesArchSession *)s->data;
	if (hs) {
		R_FREE (hs->function_frames);
		hs->function_frame_count = 0;
		if (hs->hbc) {
			hbc_close (hs->hbc);
			hs->hbc = NULL;
		}
		free (hs);
		s->data = NULL;
	}
	return true;
}

/* LoadParam reads a Hermes call-frame slot, not an architectural register.
 * Keep the slot index as an ESIL operand and use a custom value-producing op
 * so register-access analysis never invents arg0/arg1/... register names.
 * Concrete emulation cannot recover the caller-owned frame value here; zero is
 * the conventional unknown placeholder, while OPEX retains the exact slot. */
static bool esil_hbc_load_param(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
#if R2_ABIVERSION >= 87
	const RStrs slot = r_esil_pop (esil);
	if (r_strs_empty (slot)) {
		return false;
	}
#else
	char *slot = r_esil_pop (esil);
	if (!slot) {
		return false;
	}
	free (slot);
#endif
	return r_esil_pushnum (esil, 0);
}

#if R2_ABIVERSION >= 109
static bool esilcb(RArchSession *s R_UNUSED, REsil *esil, RArchEsilAction action) {
#else
static bool esilcb(RArchSession *s, RArchEsilAction action) {
	REsil *esil = s && s->arch? s->arch->esil: NULL;
#endif
	if (!esil) {
		return false;
	}
	switch (action) {
	case R_ARCH_ESIL_ACTION_INIT:
		return r_esil_set_op (esil, "HBC_LOAD_PARAM", esil_hbc_load_param,
			1, 1, R_ESIL_OP_TYPE_CUSTOM, NULL);
	case R_ARCH_ESIL_ACTION_FINI:
		return true;
	default:
		return false;
	}
}

/* Register profile for ESIL emulation */
static char *regs(RArchSession *s) {
	(void)s;
	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return NULL;
	}

	/* Hermes frame arguments and VM registers have no fixed ABI homes. */
	r_strbuf_append (sb, "=PC\tpc\n");

	/* Program counter - 64 bits at offset 0 */
	r_strbuf_append (sb, "gpr\tpc\t.64\t0\t0\n");

	/* Hermes VM has r0-r255 registers (256 total) */
	for (int i = 0; i < 256; i++) {
		r_strbuf_appendf (sb, "gpr\tr%d\t.64\t%d\t0\n", i, 8 + (i * 8));
	}

	return r_strbuf_drain (sb);
}

const RArchPlugin r_arch_plugin_r2hermes = {
	.meta = {
		.name = "hbc.arch",
		.author = "pancake",
		.desc = "Hermes bytecode disassembler",
		.license = "BSD",
	},
	.arch = "hbc",
	.bits = R_SYS_BITS_PACK1 (64),
	.cpus = "v51,v58,v59,v61,v62,v68,v69,v70,v72,v73,v76,"
		"v80,v81,v82,v83,v84,v85,v86,v87,v88,v89,"
		"v90,v91,v92,v93,v94,v95,v96,v97,v98,v99",
	.decode = &decode,
	.encode = &encode,
	.regs = regs,
	.info = archinfo,
	.mnemonics = mnemonics,
	.esilcb = esilcb,
	.init = init,
	.fini = fini,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = (void *)&r_arch_plugin_r2hermes,
	.version = R2_VERSION,
	.abiversion = R2_ABIVERSION
};
#endif
