/* r2hermes - BSD - Copyright 2025-2026 - pancake */

/* r2 core plugin for Hermes bytecode decompilation */

#include <r_core.h>
#include <hbc/hbc.h>
#include <hbc/literals.h>
#include <hbc/opcodes.h>
#include "utils.inc.c"

#define HBC_VADDR_BASE 0x10000000ULL

/* Plugin registration - need these when HBC_CORE_REGISTER_PLUGINS is enabled */
#ifdef HBC_CORE_REGISTER_PLUGINS
extern const RArchPlugin r_arch_plugin_r2hermes;
extern const RBinPlugin r_bin_plugin_r2hermes;
extern const RAsmPlugin r_asm_plugin_r2hermes;
#endif

typedef struct {
	HBC *hbc;
	RCore *core;
	char *file_path;
} HbcContext;

static const char *safe_errmsg(const char *s) {
	return r_str_get_fail (s, "Unknown error");
}

static ut32 parse_function_id(const char *addr_str) {
	const char *as = r_str_trim_head_ro (addr_str);
	if (*as) {
		ut64 fid = r_num_get (NULL, as);
		if (fid != UT64_MAX && fid < UT32_MAX) {
			return fid & UT32_MAX;
		}
	}
	return 0;
}

/* Comment callback for retrieving r2 comments (CC command) at an address */
static char *r2_comment_callback(void *context, u64 address) {
	RCore *core = (RCore *)context;
	const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, address);
	return comment? strdup (comment): NULL;
}

/* Flag callback for retrieving r2 flag/symbol names at an address */
static char *r2_flag_callback(void *context, u64 address) {
	RCore *core = (RCore *)context;
	if (core && core->flags) {
		RFlagItem *fi = r_flag_get_at (core->flags, address, true);
		if (fi && fi->name) {
			return strdup (fi->name);
		}
	}
	return NULL;
}

static const char *current_file_path(RCore *core) {
	RBinInfo *bi = r_bin_get_info (core->bin);
	return bi? bi->file: NULL;
}

/* Helper to load the current binary as HBC using provider API */
static Result hbc_load_current_binary(HbcContext *ctx, RCore *core) {
	const char *file_path = current_file_path (core);
	if (R_STR_ISEMPTY (file_path)) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "No binary loaded in r2");
	}

	/* Reload if file changed */
	if (ctx->hbc && ctx->file_path && !strcmp (ctx->file_path, file_path)) {
		return SUCCESS_RESULT ();
	}

	/* Clean up old provider */
	hbc_safe_close (&ctx->hbc);
	R_FREE (ctx->file_path);

	/* Get RBinFile from r2 (already parsed by r2) */
	RBinFile *bf = core->bin->cur;
	if (!bf) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "No binary file loaded or r2 version incompatible");
	}

	/* Open HBC from buffer */
	RETURN_IF_ERROR (hbc_open_from_buffer (bf->buf, &ctx->hbc));

	ctx->core = core;
	ctx->file_path = strdup (file_path);
	if (!ctx->file_path) {
		hbc_safe_close (&ctx->hbc);
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Out of memory");
	}
	return SUCCESS_RESULT ();
}

/* Find function ID containing a given r2 vaddr.
 *
 * r2 reports vaddrs (HBC_VADDR_BASE + paddr), but HBCFunc::offset is the raw
 * bytecode paddr. Translate before comparing — otherwise the lookup never
 * matches and `pd:h` silently falls back to decompiling all functions
 *(starting at the global one), which trips the AST budget and hides the
 * function the user actually navigated to. */
static int find_function_at_offset(HbcContext *ctx, u64 vaddr, u32 *out_id) {
	if (!out_id || !ctx->hbc) {
		return -1;
	}
	u32 paddr = (vaddr >= HBC_VADDR_BASE)? (u32) (vaddr - HBC_VADDR_BASE): (u32)vaddr;
	u32 count = hbc_function_count (ctx->hbc);
	for (u32 i = 0; i < count; i++) {
		HBCFunc fi;
		Result res = hbc_get_function_info (ctx->hbc, i, &fi);
		if (res.code == RESULT_SUCCESS) {
			if (paddr >= fi.offset && paddr - fi.offset < fi.size) {
				*out_id = i;
				return 0;
			}
		}
	}
	return -1;
}

/* Create decompile options from radare2 settings */
static HBCDecompOptions make_decompile_options(RCore *core, bool show_offsets, u64 function_base) {
	HBCDecompOptions opts = {
		.pretty_literals = r_config_get_b (core->config, "r2hermes.pretty_literals"),
		.suppress_comments = r_config_get_b (core->config, "r2hermes.suppress_comments"),
		.show_offsets = show_offsets || r_config_get_b (core->config, "r2hermes.show_offsets"),
		.function_base = function_base,
		.comment_callback = r2_comment_callback,
		.comment_context = core,
		.flag_callback = r2_flag_callback,
		.flag_context = core,
		.skip_pass1_metadata = r_config_get_b (core->config, "r2hermes.skip_pass1"),
		.skip_pass2_transform = r_config_get_b (core->config, "r2hermes.skip_pass2"),
		.skip_pass3_forin = r_config_get_b (core->config, "r2hermes.skip_pass3"),
		.skip_pass4_closure = r_config_get_b (core->config, "r2hermes.skip_pass4"),
		.force_dispatch = r_config_get_b (core->config, "r2hermes.force_dispatch"),
		.inline_closures = r_config_get_b (core->config, "r2hermes.inline_closures"),
		.inline_threshold = r_config_get_i (core->config, "r2hermes.inline_threshold"),
		.inline_max_depth = r_config_get_i (core->config, "r2hermes.inline_depth"),
		.max_ast_statements = r_config_get_i (core->config, "r2hermes.max_ast"),
		.max_output_bytes = r_config_get_i (core->config, "r2hermes.max_bytes")
	};
	return opts;
}

/* Decompile function at current offset or all functions if not in a function */
static void cmd_decompile_current_ex(HbcContext *ctx, RCore *core, bool show_offsets) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}

	u32 function_id = 0;
	int found = find_function_at_offset (ctx, (u64)core->addr, &function_id);

	if (found == 0) {
		/* Found function at current offset - get its base address */
		HBCFunc fi;
		Result fres = hbc_get_function_info (ctx->hbc, function_id, &fi);
		u64 func_base = (fres.code == RESULT_SUCCESS)? fi.offset: 0;
		HBCDecompOptions opts = make_decompile_options (core, show_offsets, func_base);
		char *output = NULL;
		res = hbc_decomp_fn (ctx->hbc, function_id, opts, &output);
		if (res.code == RESULT_SUCCESS && output) {
			r_str_trim (output);
			r_cons_println (core->cons, output);
		} else {
			R_LOG_ERROR ("Decompiling function %u: %s", function_id, safe_errmsg (res.error_message));
		}
		free (output);
	} else {
		/* Not in a function, decompile all - use 0 as base since multiple functions */
		HBCDecompOptions opts = make_decompile_options (core, show_offsets, 0);
		char *output = NULL;
		res = hbc_decomp_all (ctx->hbc, opts, &output);
		if (res.code == RESULT_SUCCESS && output) {
			r_str_trim (output);
			r_cons_println (core->cons, output);
		} else {
			R_LOG_ERROR ("Error decompiling: %s", safe_errmsg (res.error_message));
		}
		free (output);
	}
}

/* Decompile all functions */
static void cmd_decompile_all_ex(HbcContext *ctx, RCore *core, bool show_offsets) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}

	HBCDecompOptions opts = make_decompile_options (core, show_offsets, 0);
	char *output = NULL;
	res = hbc_decomp_all (ctx->hbc, opts, &output);
	if (res.code == RESULT_SUCCESS && output) {
		r_str_trim (output);
		r_cons_println (core->cons, output);
	} else {
		R_LOG_ERROR ("Error decompiling: %s", safe_errmsg (res.error_message));
	}
	free (output);
}

/* Decompile current function by address */
static void cmd_decompile_function_ex(HbcContext *ctx, RCore *core, const char *addr_str, bool show_offsets) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}
	u32 function_id = parse_function_id (addr_str);
	u32 count = hbc_function_count (ctx->hbc);
	if (function_id >= count) {
		R_LOG_ERROR ("function id %u out of range (count=%u)", function_id, count);
		return;
	}
	/* Get function base address for offset calculation */
	HBCFunc fi;
	Result fres = hbc_get_function_info (ctx->hbc, function_id, &fi);
	u64 func_base = (fres.code == RESULT_SUCCESS)? fi.offset: 0;
	HBCDecompOptions opts = make_decompile_options (core, show_offsets, func_base);
	char *output = NULL;
	res = hbc_decomp_fn (ctx->hbc, function_id, opts, &output);
	if (res.code == RESULT_SUCCESS && output) {
		r_str_trim (output);
		r_cons_println (core->cons, output);
	} else {
		R_LOG_ERROR ("Decompiling function %u: %s", function_id, safe_errmsg (res.error_message));
	}
	free (output);
}

static bool parse_offset_line(char *line, size_t len, ut64 *addr, char **body) {
	if (len < 12 || line[0] != '0' || line[1] != 'x' || !isxdigit ((unsigned char)line[2])) {
		return false;
	}
	char *end = NULL;
	ut64 n = strtoull (line + 2, &end, 16);
	if (end != line + 10 || end[0] != ':' || end[1] != ' ') {
		return false;
	}
	*addr = n;
	*body = end + 2;
	return true;
}

static void print_decompile_comment_cmds(RCore *core, char *output) {
	const ut64 addr_base = r_config_get_b (core->config, "io.va")? HBC_VADDR_BASE: 0;
	for (char *p = output; *p;) {
		char *eol = strchr (p, '\n');
		size_t line_len = eol? (size_t) (eol - p): strlen (p);
		if (eol) {
			*eol = 0;
		}
		ut64 paddr = 0;
		char *comment = NULL;
		if (parse_offset_line (p, line_len, &paddr, &comment)) {
			r_str_trim (comment);
			if (R_STR_ISNOTEMPTY (comment) && strcmp (comment, "{") && strcmp (comment, "}")) {
				char *b64 = r_base64_encode_dyn ((const ut8 *)comment, -1);
				if (b64) {
					r_cons_printf (core->cons, "CCu base64:%s @ 0x%08" PFMT64x "\n", b64, addr_base + paddr);
					free (b64);
				}
			}
		}
		if (!eol) {
			break;
		}
		p = eol + 1;
	}
}

static void cmd_decompile_comment_cmds(HbcContext *ctx, RCore *core, const char *arg) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}

	const char *as = r_str_trim_head_ro (arg);
	bool all = false;
	u32 function_id = 0;
	if (*as == 'a' && (!as[1] || isspace ((unsigned char)as[1]))) {
		all = true;
	} else if (*as) {
		function_id = parse_function_id (as);
	} else if (find_function_at_offset (ctx, (u64)core->addr, &function_id) != 0) {
		all = true;
	}

	HBCDecompOptions opts = make_decompile_options (core, true, 0);
	opts.suppress_comments = true;
	opts.comment_callback = NULL;

	char *output = NULL;
	if (all) {
		res = hbc_decomp_all (ctx->hbc, opts, &output);
	} else {
		u32 count = hbc_function_count (ctx->hbc);
		if (function_id >= count) {
			R_LOG_ERROR ("function id %u out of range (count=%u)", function_id, count);
			return;
		}
		res = hbc_decomp_fn (ctx->hbc, function_id, opts, &output);
	}
	if (res.code == RESULT_SUCCESS && output) {
		print_decompile_comment_cmds (core, output);
	} else {
		R_LOG_ERROR ("Error decompiling: %s", safe_errmsg (res.error_message));
	}
	free (output);
}

/* List available functions */
static void cmd_list_functions(HbcContext *ctx, RCore *core) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}

	u32 count = hbc_function_count (ctx->hbc);
	r_cons_printf (core->cons, "Functions (%u):\n", count);

	for (u32 i = 0; i < count; i++) {
		HBCFunc info;
		Result res = hbc_get_function_info (ctx->hbc, i, &info);
		if (res.code == RESULT_SUCCESS) {
			r_cons_printf (core->cons, "  [%3u] %s at 0x%08x size=0x%x params=%u\n", i, r_str_get_fail (info.name, "unknown"), info.offset, info.size, info.param_count);
		}
	}
}

static void print_eval_help(RCore *core) {
	r_cons_print (core->cons,
		"Usage: r2hermes-E[jq]\n"
		" r2hermes-E       List direct eval instruction sites\n"
		" r2hermes-Ej      List direct eval instruction sites as JSON\n"
		" r2hermes-Eq      List only direct eval instruction addresses\n");
}

/* List direct eval instruction sites */
static void cmd_list_eval_functions(HbcContext *ctx, RCore *core, const char *arg) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}
	while (arg && *arg && isspace ((unsigned char)*arg)) {
		arg++;
	}
	const bool as_json = arg && *arg == 'j';
	const bool quiet = arg && *arg == 'q';
	if (arg && *arg == '?') {
		print_eval_help (core);
		return;
	}
	if (arg && *arg && !as_json && !quiet) {
		R_LOG_ERROR ("Invalid r2hermes-E mode. Use r2hermes-E? for help");
		return;
	}
	HBCEvalSites sites = { 0 };
	res = hbc_find_eval_sites (ctx->hbc, &sites);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}
	if (as_json) {
		PJ *pj = r_core_pj_new (core);
		pj_a (pj);
		for (u32 i = 0; i < sites.count; i++) {
			const HBCEvalSite *site = &sites.sites[i];
			pj_o (pj);
			pj_kn (pj, "address", HBC_VADDR_BASE + (ut64)site->address);
			pj_kn (pj, "function_id", site->function_id);
			pj_kn (pj, "offset", site->offset);
			pj_kn (pj, "function_address", HBC_VADDR_BASE + (ut64)site->function_address);
			pj_ks (pj, "name", r_str_get_fail (site->function_name, "unknown"));
			pj_kb (pj, "strict", site->strict);
			pj_end (pj);
		}
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
		hbc_free_eval_sites (&sites);
		return;
	}
	for (u32 i = 0; i < sites.count; i++) {
		const HBCEvalSite *site = &sites.sites[i];
		ut64 address = HBC_VADDR_BASE + (ut64)site->address;
		ut64 function_address = HBC_VADDR_BASE + (ut64)site->function_address;
		if (quiet) {
			r_cons_printf (core->cons, "0x%08" PFMT64x "\n", address);
		} else {
			r_cons_printf (core->cons,
				"0x%08" PFMT64x " f=%u +0x%x func=0x%08" PFMT64x " strict=%s name=%s\n",
				address,
				site->function_id,
				site->offset,
				function_address,
				site->strict? "true": "false",
				r_str_get_fail (site->function_name, "unknown"));
		}
	}
	hbc_free_eval_sites (&sites);
}

/* Show file information */
static void cmd_file_info(HbcContext *ctx, RCore *core) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}

	HBCHeader header;
	res = hbc_get_header (ctx->hbc, &header);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("reading header: %s", safe_errmsg (res.error_message));
		return;
	}
	RCons *cons = core->cons;

	r_cons_printf (cons,
		"Hermes Bytecode File Information:\n"
		"  Version: %u\n"
		"  File Length: %u bytes\n"
		"  Functions: %u\n"
		"  Strings: %u\n"
		"  String Kinds: %u\n"
		"  Overflow Strings: %u\n"
		"  String Storage Size: %u\n"
		"  Identifiers: %u\n"
		"  Global Code Index: %u\n"
		"  Function Sources: %u\n"
		"  Debug Info Offset: %u\n"
		"  BigInts: %u (%u bytes)\n"
		"  RegExps: %u (%u bytes)\n"
		"  Literal Value Buffer: %u bytes\n"
		"  Array Buffer: %u bytes\n"
		"  Object Key Buffer: %u bytes\n"
		"  Object Value Buffer: %u bytes\n"
		"  Object Shapes: %u\n"
		"  CJS Modules: %u\n"
		"  Static Builtins: %s\n"
		"  CJS Modules Statically Resolved: %s\n"
		"  Has Async: %s\n",
		header.version,
		header.fileLength,
		header.functionCount,
		header.stringCount,
		header.stringKindCount,
		header.overflowStringCount,
		header.stringStorageSize,
		header.identifierCount,
		header.globalCodeIndex,
		header.functionSourceCount,
		header.debugInfoOffset,
		header.bigIntCount,
		header.bigIntStorageSize,
		header.regExpCount,
		header.regExpStorageSize,
		header.literalValueBufferSize,
		header.arrayBufferSize,
		header.objKeyBufferSize,
		header.objValueBufferSize,
		header.objShapeTableCount,
		header.cjsModuleCount,
		header.staticBuiltins? "yes": "no",
		header.cjsModulesStaticallyResolved? "yes": "no",
		header.hasAsync? "yes": "no");

	HBCDebugInfo di = { 0 };
	if (hbc_get_debug_info (ctx->hbc, &di).code == RESULT_SUCCESS) {
		r_cons_printf (cons,
			"  Debug Info Present: %s\n",
			di.has_debug_info? "yes": "no");
		if (di.has_debug_info) {
			r_cons_printf (cons,
				"  Debug Files: %u (%u bytes)\n"
				"  Debug File Regions: %u\n"
				"  Functions With Debug Info: %u\n"
				"  Source Locations: %u bytes\n"
				"  Scope Descriptors: %u bytes\n"
				"  Textified Callees: %u bytes\n"
				"  Debug String Table: %u bytes\n"
				"  Debug Data Size: %u bytes\n",
				di.filename_count,
				di.filename_storage_size,
				di.file_region_count,
				di.functions_with_debug_info,
				di.source_locations_size,
				di.scope_desc_data_size,
				di.textified_data_size,
				di.string_table_size,
				di.debug_data_size);
		}
	}

	char hex[41] = { 0 };
	r_hex_bin2str (header.sourceHash, 20, hex);
	r_cons_printf (cons,
		"\nHash Information (for binary patching):\n"
		"  Source Hash (header): %s\n",
		hex);
	const ut64 file_size = r_io_size (core->io);
	const ut64 expected_size = (ut64)header.fileLength + 20;

	r_cons_printf (cons, "  File size: %" PFMT64u " bytes\n", file_size);
	r_cons_printf (cons, "  Header fileLength: %u bytes\n", header.fileLength);

	if (file_size >= expected_size) {
		/* Footer exists or file has extra bytes - read and verify */
		ut8 footer[20] = { 0 };
		r_io_read_at (core->io, header.fileLength, footer, 20);
		r_hex_bin2str (footer, 20, hex);
		r_cons_printf (core->cons, "  Footer Hash (stored): %s\n", hex);

		char *computed = r_core_cmd_strf (core, "ph sha1 %u @0", header.fileLength);
		if (computed) {
			r_str_trim (computed);
			r_cons_printf (core->cons, "  Footer Hash (computed): %s\n", computed);
			bool valid = (strlen (computed) == 40 && !strcmp (computed, hex));
			r_cons_printf (core->cons, "  Status: %s\n", valid? "VALID": "INVALID");
			if (!valid || file_size != expected_size) {
				r_cons_printf (core->cons, "  Fix: .(fix-hbc)  or  r2 -wqc '.(fix-hbc)' file.hbc\n");
			}
			if (file_size > expected_size) {
				r_cons_printf (core->cons, "  Warning: File has %" PFMT64u " extra bytes after footer\n", file_size - expected_size);
			}
			free (computed);
		}
	} else if (file_size == (ut64)header.fileLength && file_size >= 20) {
		/* fileLength == file_size: Check if last 20 bytes are a valid footer
		 *(some versions include footer in fileLength) */
		ut64 content_size = file_size - 20;
		ut8 footer[20] = { 0 };
		r_io_read_at (core->io, content_size, footer, 20);
		r_hex_bin2str (footer, 20, hex);

		char *computed = r_core_cmd_strf (core, "ph sha1 %" PFMT64u " @0", content_size);
		if (computed) {
			r_str_trim (computed);
			bool valid = (strlen (computed) == 40 && !strcmp (computed, hex));
			if (valid) {
				r_cons_printf (core->cons, "  Footer Hash (stored): %s\n", hex);
				r_cons_printf (core->cons, "  Footer Hash (computed): %s\n", computed);
				r_cons_printf (core->cons, "  Status: VALID (footer included in fileLength)\n");
			} else {
				r_cons_printf (core->cons, "  Footer: NOT PRESENT (file ends at fileLength)\n");
				r_cons_printf (core->cons, "  Fix: .(fix-hbc)  or  r2 -wqc '.(fix-hbc)' file.hbc\n");
			}
			free (computed);
		} else {
			r_cons_printf (core->cons, "  Footer: NOT PRESENT (file ends at fileLength)\n");
			r_cons_printf (core->cons, "  Fix: .(fix-hbc)  or  r2 -wqc '.(fix-hbc)' file.hbc\n");
		}
	} else {
		r_cons_printf (core->cons, "  Footer: UNKNOWN (file size mismatch)\n");
		r_cons_printf (core->cons, "  Expected: %" PFMT64u " or %u bytes, got %" PFMT64u "\n", expected_size, header.fileLength, file_size);
		r_cons_printf (core->cons, "  Fix: .(fix-hbc)  or  r2 -wqc '.(fix-hbc)' file.hbc\n");
	}
}

static void cmd_source_lines(HbcContext *ctx, RCore *core, const char *arg) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}
	HBCSourceLineArray lines = { 0 };
	res = hbc_get_source_lines (ctx->hbc, &lines);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("source lines: %s", safe_errmsg (res.error_message));
		hbc_free_source_lines (&lines);
		return;
	}
	const char *as = r_str_trim_head_ro (arg);
	const bool filter = *as != '\0';
	const ut32 filter_id = filter? parse_function_id (as): 0;
	for (u32 i = 0; i < lines.count; i++) {
		const HBCSourceLine *sl = &lines.lines[i];
		if (filter && sl->function_id != filter_id) {
			continue;
		}
		r_cons_printf (core->cons, "0x%08x f=%u +0x%x %s:%u:%u stmt=%u\n", sl->address, sl->function_id, sl->function_address, sl->filename? sl->filename: "", sl->line, sl->column, sl->statement);
	}
	hbc_free_source_lines (&lines);
}

/* Emit a JSON error envelope compatible with the {code, annotations, errors} format */
static void emit_json_error(RCore *core, const char *msg) {
	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	pj_ks (pj, "code", "");
	pj_ka (pj, "annotations");
	pj_end (pj);
	pj_ka (pj, "errors");
	pj_s (pj, msg);
	pj_end (pj);
	pj_end (pj);
	char *s = pj_drain (pj);
	r_cons_println (core->cons, s);
	free (s);
}

typedef struct {
	size_t start;
	size_t end;
	u64 offset;
} LineAnn;

/* JSON output for a function in the codemeta-compatible {code, annotations, errors} shape.
 * Uses show_offsets=true internally and parses the "0xHHHHHHHH: " line prefixes to
 * produce per-line offset annotations, then strips the prefix from the emitted code. */
static void cmd_json(HbcContext *ctx, RCore *core, const char *addr_str) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code != RESULT_SUCCESS) {
		emit_json_error (core, safe_errmsg (res.error_message));
		return;
	}

	u32 count = hbc_function_count (ctx->hbc);
	u32 function_id = 0;
	const char *as = r_str_trim_head_ro (addr_str);
	if (*as) {
		function_id = parse_function_id (addr_str);
	} else if (find_function_at_offset (ctx, (u64)core->addr, &function_id) != 0) {
		emit_json_error (core, "No function at current offset");
		return;
	}
	if (function_id >= count) {
		emit_json_error (core, "function id out of range");
		return;
	}

	HBCFunc fi;
	Result fres = hbc_get_function_info (ctx->hbc, function_id, &fi);
	u64 func_base = (fres.code == RESULT_SUCCESS)? fi.offset: 0;

	HBCDecompOptions opts = make_decompile_options (core, true, func_base);

	char *output = NULL;
	res = hbc_decomp_fn (ctx->hbc, function_id, opts, &output);
	if (res.code != RESULT_SUCCESS || !output) {
		emit_json_error (core, safe_errmsg (res.error_message));
		free (output);
		return;
	}

	RStrBuf *code_buf = r_strbuf_new ("");
	LineAnn *anns = NULL;
	size_t anns_n = 0, anns_cap = 0;

	char *p = output;
	while (*p) {
		char *eol = strchr (p, '\n');
		size_t line_len = eol? (size_t) (eol - p): strlen (p);

		u64 line_offset = 0;
		char *line = p;
		bool has_offset = parse_offset_line (p, line_len, &line_offset, &line);

		size_t start = r_strbuf_length (code_buf);
		r_strbuf_append_n (code_buf, line, line_len - (size_t) (line - p));
		r_strbuf_append (code_buf, "\n");
		size_t end = r_strbuf_length (code_buf);

		if (has_offset) {
			if (anns_n == anns_cap) {
				anns_cap = anns_cap? anns_cap * 2: 64;
				LineAnn *grown = realloc (anns, anns_cap * sizeof (LineAnn));
				if (!grown) {
					break;
				}
				anns = grown;
			}
			anns[anns_n].start = start;
			anns[anns_n].end = end;
			anns[anns_n].offset = line_offset;
			anns_n++;
		}

		if (!eol) {
			break;
		}
		p = eol + 1;
	}

	char *cleaned = r_strbuf_drain (code_buf);

	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	pj_ks (pj, "code", cleaned? cleaned: "");
	pj_ka (pj, "annotations");
	for (size_t i = 0; i < anns_n; i++) {
		pj_o (pj);
		pj_ks (pj, "type", "offset");
		pj_kn (pj, "start", anns[i].start);
		pj_kn (pj, "end", anns[i].end);
		pj_kn (pj, "offset", anns[i].offset);
		pj_end (pj);
	}
	pj_end (pj);
	pj_ka (pj, "errors");
	pj_end (pj);
	pj_end (pj);
	char *s = pj_drain (pj);
	r_cons_println (core->cons, s);
	free (s);
	free (cleaned);
	free (anns);
	free (output);
}

/* ==========================================================================
 * Literal-buffer commands (r2hermes-L*)
 *
 * Work against the lazy HBC literal cache. Registration in r2 is additive:
 * flags (lit.arr.* / lit.obj.*) and CC comments are created at the literal
 * paddr; code→data xrefs are added for every call site. None of this is
 * attempted while plain disasm runs — the cache only populates on demand.
 * ========================================================================== */

static const char *lit_kind_prefix(HBCLiteralKind k) {
	return k == HBC_LIT_ARRAY? "lit.arr.": "lit.obj.";
}

/* Register r2 artifacts for one cache entry. Safe to call repeatedly. */
static void register_r2_artifacts(RCore *core, const HBCLiteralEntry *e) {
	if (!e->paddr) {
		return;
	}
	ut64 base = r_config_get_b (core->config, "io.va")? HBC_VADDR_BASE: 0;
	ut64 vaddr = base + e->paddr;
	char flag_name[64];
	snprintf (flag_name, sizeof (flag_name), "%s0x%x", lit_kind_prefix (e->kind), e->paddr);
	r_flag_set (core->flags, flag_name, vaddr, 1);
	if (e->formatted && *e->formatted) {
		r_meta_set_string (core->anal, R_META_TYPE_COMMENT, vaddr, e->formatted);
	}
	for (u32 i = 0; i < e->xref_count; i++) {
		ut64 from = base + e->xref_addrs[i];
		r_anal_xrefs_set (core->anal, from, vaddr, R_ANAL_REF_TYPE_DATA);
	}
}

static void register_all_artifacts(RCore *core, HBC *hbc) {
	const HBCLiteralEntry *arr = NULL;
	u32 n = 0;
	if (hbc_literals_list (hbc, &arr, &n).code == RESULT_SUCCESS) {
		for (u32 i = 0; i < n; i++) {
			register_r2_artifacts (core, &arr[i]);
		}
	}
}

static const char *kind_label(HBCLiteralKind k) {
	return k == HBC_LIT_ARRAY? "array": "object";
}

/* Make sure the current binary is loaded into the core plugin's HbcContext. */
static Result ensure_hbc_loaded(HbcContext *ctx, RCore *core, HBC **out) {
	Result res = hbc_load_current_binary (ctx, core);
	if (res.code == RESULT_SUCCESS) {
		*out = ctx->hbc;
	}
	return res;
}

/* Populate the literal cache on demand by scanning function code. */
static bool ensure_lit_cache_populated(RCore *core, HBC *hbc) {
	if (hbc_literals_count (hbc) > 0) {
		return true;
	}
	Result r = hbc_literals_scan_code (hbc, NULL);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("scan failed: %s", safe_errmsg (r.error_message));
		return false;
	}
	register_all_artifacts (core, hbc);
	return true;
}

/* Shared setup for lit list commands. Returns the entries and count on
 * success; writes a non-NULL *out_arr only when *out_count > 0. */
static Result lit_list_collect(HbcContext *ctx, RCore *core, const HBCLiteralEntry **out_arr, u32 *out_n) {
	*out_arr = NULL;
	*out_n = 0;
	HBC *hbc = NULL;
	RETURN_IF_ERROR (ensure_hbc_loaded (ctx, core, &hbc));
	if (!ensure_lit_cache_populated (core, hbc)) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_DATA, "literal cache not populated");
	}
	RETURN_IF_ERROR (hbc_literals_list (hbc, out_arr, out_n));
	return SUCCESS_RESULT ();
}

static void cmd_lit_list_quiet(HbcContext *ctx, RCore *core) {
	const HBCLiteralEntry *arr = NULL;
	u32 n = 0;
	Result r = lit_list_collect (ctx, core, &arr, &n);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
	} else {
		ut64 base = r_config_get_b (core->config, "io.va")? HBC_VADDR_BASE: 0;
		for (u32 i = 0; i < n; i++) {
			const HBCLiteralEntry *e = &arr[i];
			const ut64 addr = base + e->paddr;
			const char *fmt = e->formatted? e->formatted: "";
			r_cons_printf (core->cons, "0x%" PFMT64x " %s\n", addr, fmt);
		}
	}
}

static void print_xref_line(RCore *core, const HBCLiteralEntry *e, bool va) {
	ut64 base = va? (ut64)HBC_VADDR_BASE: 0;
	r_cons_printf (core->cons, "0x%" PFMT64x, base + e->paddr);
	for (u32 j = 0; j < e->xref_count; j++) {
		r_cons_printf (core->cons, " 0x%" PFMT64x, base + (ut64)e->xref_addrs[j]);
	}
	r_cons_println (core->cons, "");
}

static void cmd_lit_list_xrefs(HbcContext *ctx, RCore *core, const char *args) {
	const HBCLiteralEntry *arr = NULL;
	u32 n = 0;
	Result r = lit_list_collect (ctx, core, &arr, &n);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	bool va = r_config_get_b (core->config, "io.va");
	/* Parse optional address argument. Accepts 0x... or bare hex. */
	if (R_STR_ISNOTEMPTY (args)) {
		args = r_str_trim_head_ro (args);
		ut64 want = r_num_get (core->num, args);
		ut64 base = va? (ut64)HBC_VADDR_BASE: 0;
		ut64 target_paddr = (want >= base)? (want - base): want;
		bool found = false;
		for (u32 i = 0; i < n; i++) {
			if (arr[i].paddr == target_paddr) {
				print_xref_line (core, &arr[i], va);
				found = true;
			}
		}
		if (!found) {
			R_LOG_ERROR ("no literal at that address");
		}
		return;
	}
	for (u32 i = 0; i < n; i++) {
		print_xref_line (core, &arr[i], va);
	}
}

static void cmd_lit_list(HbcContext *ctx, RCore *core, bool as_json) {
	const HBCLiteralEntry *arr = NULL;
	u32 n = 0;
	Result r = lit_list_collect (ctx, core, &arr, &n);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	if (n == 0) {
		R_LOG_INFO ("No SLP literals found");
		return;
	}
	if (as_json) {
		PJ *pj = r_core_pj_new (core);
		pj_a (pj);
		for (u32 i = 0; i < n; i++) {
			const HBCLiteralEntry *e = &arr[i];
			pj_o (pj);
			pj_ks (pj, "kind", kind_label (e->kind));
			pj_kn (pj, "num_items", e->num_items);
			pj_kn (pj, "primary_id", e->primary_id);
			pj_kn (pj, "secondary_id", e->secondary_id);
			pj_kn (pj, "paddr", e->paddr);
			pj_kn (pj, "vaddr", HBC_VADDR_BASE + e->paddr);
			pj_ks (pj, "formatted", e->formatted? e->formatted: "");
			pj_ka (pj, "xrefs");
			for (u32 j = 0; j < e->xref_count; j++) {
				pj_N (pj, HBC_VADDR_BASE + (ut64)e->xref_addrs[j]);
			}
			pj_end (pj);
			pj_end (pj);
		}
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
		return;
	}
	r_cons_printf (core->cons, "literals: %u\n", n);
	bool va = r_config_get_b (core->config, "io.va");
	ut64 base = va? HBC_VADDR_BASE: 0;
	for (u32 i = 0; i < n; i++) {
		const HBCLiteralEntry *e = &arr[i];
		const char *pavastr = va? "vaddr": "paddr";
		r_cons_printf (core->cons,
			"%-6s n=%-4u id=(%u,%u) %s=0x%08" PFMT64x " xrefs=%u",
			kind_label (e->kind),
			e->num_items,
			e->primary_id,
			e->secondary_id,
			pavastr,
			base + e->paddr,
			e->xref_count);
		for (u32 j = 0; j < e->xref_count; j++) {
			r_cons_printf (core->cons, " 0x%" PFMT64x, base + e->xref_addrs[j]);
		}
		r_cons_printf (core->cons, "  %s\n", e->formatted? e->formatted: "");
	}
}

static void cmd_lit_scan_pool(HbcContext *ctx, RCore *core, HBCLiteralKind kind) {
	HBC *hbc = NULL;
	Result r = ensure_hbc_loaded (ctx, core, &hbc);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	HBCPoolGroup *groups = NULL;
	u32 n = 0;
	r = hbc_literals_scan_pool (hbc, kind, &groups, &n);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("pool scan failed: %s", safe_errmsg (r.error_message));
		return;
	}
	r_cons_printf (core->cons, "%s pool: %u groups\n", kind_label (kind), n);
	for (u32 i = 0; i < n; i++) {
		r_cons_printf (core->cons,
			"  paddr=0x%08x pool_off=0x%08x n=%-4u tag=%u\n",
			groups[i].paddr,
			groups[i].pool_offset,
			groups[i].num_items,
			groups[i].tag);
	}
	free (groups);
}

/* Print r2 oneliners that register flag + comment + xrefs for one entry.
 * When va is true addresses are shown as vaddrs (HBC_VADDR_BASE + paddr),
 * otherwise as paddr. */
static void print_r2_for_entry(RCore *core, const HBCLiteralEntry *e, bool va) {
	ut64 base = va? (ut64)HBC_VADDR_BASE: 0;
	ut64 vaddr = base + e->paddr;
	const char *prefix = lit_kind_prefix (e->kind);
	/* flag at literal vaddr */
	r_cons_printf (core->cons, "f %s0x%x 1 @ 0x%" PFMT64x "\n", prefix, e->paddr, vaddr);
	/* embed the formatted text as a comment at the literal vaddr */
	if (e->formatted && *e->formatted) {
		char *b64 = r_base64_encode_dyn ((const ut8 *)e->formatted, -1);
		if (b64) {
			r_cons_printf (core->cons, "CCu base64:%s @ 0x%" PFMT64x "\n", b64, vaddr);
			free (b64);
		}
	}
	/* xref from each call site to the literal */
	for (u32 j = 0; j < e->xref_count; j++) {
		ut64 from = base + (ut64)e->xref_addrs[j];
		r_cons_printf (core->cons, "axd 0x%" PFMT64x " 0x%" PFMT64x "\n", vaddr, from);
	}
}

static void cmd_lit_print_r2(HbcContext *ctx, RCore *core, const char *args) {
	const HBCLiteralEntry *arr = NULL;
	u32 n = 0;
	Result r = lit_list_collect (ctx, core, &arr, &n);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	bool va = r_config_get_b (core->config, "io.va");
	if (args) {
		while (*args && isspace ((unsigned char)*args)) {
			args++;
		}
	}
	if (args && *args) {
		ut64 want = r_num_get (core->num, args);
		ut64 base = va? (ut64)HBC_VADDR_BASE: 0;
		ut64 target_paddr = (want >= base)? (want - base): want;
		bool found = false;
		for (u32 i = 0; i < n; i++) {
			if (arr[i].paddr == target_paddr) {
				print_r2_for_entry (core, &arr[i], va);
				found = true;
			}
		}
		if (!found) {
			R_LOG_ERROR ("no literal at that address");
		}
		return;
	}
	for (u32 i = 0; i < n; i++) {
		print_r2_for_entry (core, &arr[i], va);
	}
}

static void cmd_lit_reset(HbcContext *ctx, RCore *core) {
	HBC *hbc = NULL;
	Result r = ensure_hbc_loaded (ctx, core, &hbc);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	hbc_literals_reset (hbc);
	r_cons_println (core->cons, "literal cache reset (r2 flags/comments/xrefs kept — use 'f- lit.*' to drop)");
}

static void cmd_lit_get(HbcContext *ctx, RCore *core, const char *args) {
	HBC *hbc = NULL;
	Result r = ensure_hbc_loaded (ctx, core, &hbc);
	if (r.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (r.error_message));
		return;
	}
	/* Syntax: r2hermes-Lg a <num> <array_id> (array)
	 *         r2hermes-Lg o <num> <primary> [<sec>] (object) */
	char kindc = 0;
	u64 num = 0, primary = 0, secondary = 0;
	if (!args || sscanf (args, " %c %" SCNu64 " %" SCNu64 " %" SCNu64, &kindc, &num, &primary, &secondary) < 3) {
		R_LOG_ERROR ("usage: r2hermes-Lg {a|o} <num_items> <primary_id> [<secondary_id>]");
		return;
	}
	HBCLiteralKind kind = (kindc == 'a')? HBC_LIT_ARRAY: HBC_LIT_OBJECT;
	char *text = NULL;
	r = hbc_literals_format_raw (hbc, kind, (u32)num, (u32)primary, (u32)secondary, &text);
	if (r.code != RESULT_SUCCESS || !text) {
		R_LOG_ERROR ("format failed: %s", safe_errmsg (r.error_message));
		free (text);
		return;
	}
	r_cons_println (core->cons, text);
	free (text);
}

static void cmd_lit_toggle_inline(RCore *core) {
	bool next = !r_config_get_b (core->config, "r2hermes.inline_buffer_literals");
	r_config_set_b (core->config, "r2hermes.inline_buffer_literals", next);
	r_cons_printf (core->cons, "inline buffer literals: %s\n", next? "on": "off");
}

/* Show help */
static const char r2hermes_helpmsg[] =
	"Usage: r2hermes-L[subcmd]\n"
	" r2hermes-L            List cached literals and constructor addresses (auto-scans if empty)\n"
	" r2hermes-Lj           List as JSON (auto-scans if needed)\n"
	" r2hermes-Lq           List as `<addr> <formatted>` per line (addresses use io.va)\n"
	" r2hermes-Lx [addr]    List as `<addr> <xref1> <xref2> ...` (addresses use io.va)\n"
	"                  With addr: print all literals sharing that pool address\n"
	" r2hermes-Lp[ao]       Scan SLP pool (default: arrays; a=arrays, o=objects)\n"
	" r2hermes-LR           Reset literal cache (does not remove r2 flags/comments)\n"
	" r2hermes-Lr [addr]    Print r2 oneliners (f/CC/axd) to register flag+comment+xrefs\n"
	"                  With addr: print all literals sharing that pool address\n"
	" r2hermes-Lg <k> <n> <primary> [<sec>]\n"
	"                  Format a literal from raw params (k=a|o)\n"
	" r2hermes-Li           Toggle inline literal comments in disasm\n"
	" r2hermes-L?           This help\n";

static void r2hermes_help(RCore *core) {
	const char msg[] =
		"Usage: r2hermes[-arg]  # see also pd:h for decompilation\n"
		"r2hermes-h       - help message (same as r2hermes-?, see pd:h? too)\n"
		"r2hermes-A       - Import symbols and entrypoints\n"
		"r2hermes-AA      - Also import strings and SLP literal comments/xrefs\n"
		"r2hermes-AAA     - Also analyze bytecode references\n"
		"r2hermes-AAAA    - Also perform full analysis (aaa)\n"
		"r2hermes-E[jq]   - List direct eval instruction sites (j=JSON, q=addresses only)\n"
		"r2hermes-H       - Show file information and hash status\n"
		"r2hermes-L[?]    - SLP literal cache: list/scan/reset/format/toggle\n"
		"r2hermes-S[jr?]  - emit SBOM from SLP literals (j=CycloneDX JSON, r=raw input)\n"
		"r2hermes-V[j?]   - Show bytecode and React Native versions (HBC or libhermes.so)\n";
	r_cons_print (core->cons, msg);
}

static void cmd_help(RCore *core) {
	r_cons_print (core->cons,
		"Usage: pd:h[subcommand] (see r2hermes-? for more commands)\n"
		"Hermes bytecode decompiler via libhbc\n\n"
		"Subcommands:\n"
		"  pd:h           - Decompile function at current offset (or all if not in function)\n"
		"  pd:h* [id|a]   - Emit CCu commands for decompiled lines\n"
		"  pd:hc [id]     - Decompile function by id\n"
		"  pd:ha          - Decompile all functions\n"
		"  pd:hf          - List all functions\n"
		"  pd:hj [id]     - JSON output for function\n"
		"  pd:ho [id]     - Decompile with offsets (addresses) per statement\n"
		"  pd:hoa         - Decompile all with offsets\n"
		"  pd:hs [id]     - List source-line information\n"
		"  pd:h?          - Show this help\n"
		"\nNote: r2 comments (CC command) are automatically inlined in decompiler output.\n");
}

static void cmd_literals(HbcContext *ctx, RCore *core, const char *arg) {
	while (*arg && isspace ((unsigned char)*arg)) {
		arg++;
	}
	switch (*arg) {
	case 0:
		cmd_lit_list (ctx, core, false);
		break;
	case 'j':
		cmd_lit_list (ctx, core, true);
		break;
	case 'q':
		cmd_lit_list_quiet (ctx, core);
		break;
	case 'x':
		cmd_lit_list_xrefs (ctx, core, arg + 1);
		break;
	case 'p':
		{
			HBCLiteralKind kind = (arg[1] == 'o')? HBC_LIT_OBJECT: HBC_LIT_ARRAY;
			cmd_lit_scan_pool (ctx, core, kind);
			break;
		}
	case 'R':
		cmd_lit_reset (ctx, core);
		break;
	case 'r':
		cmd_lit_print_r2 (ctx, core, arg + 1);
		break;
	case 'g':
		cmd_lit_get (ctx, core, arg + 1);
		break;
	case 'i':
		cmd_lit_toggle_inline (core);
		break;
	case '?':
		r_cons_print (core->cons, r2hermes_helpmsg);
		break;
	default:
		R_LOG_ERROR ("Unknown subcommand. Use r2hermes-L? for help");
		break;
	}
}

#include "sbom.inc.c"
#include "version.inc.c"

static void analysis_xref(RCore *core, ut64 from, ut64 target, RAnalRefType type, bool va) {
	if (target == UT64_MAX || target < HBC_VADDR_BASE) {
		return;
	}
	if (!va) {
		target -= HBC_VADDR_BASE;
	}
	if (r_io_is_valid_offset (core->io, target, 0)) {
		r_anal_xrefs_set (core->anal, from, target, type);
	}
}

/* Decode complete functions, including tails shorter than the maximum opcode
 * size that the generic aar scan skips. Decode at vaddrs so absolute function
 * and string operands from the architecture plugin share one address space. */
static void analyze_function_refs(RCore *core, HBC *hbc, u32 id, bool va) {
	HBCFunc fi;
	const u8 *code = NULL;
	u32 size = 0;
	if (hbc_get_function_info (hbc, id, &fi).code != RESULT_SUCCESS ||
		hbc_get_function_bytecode (hbc, id, &code, &size).code != RESULT_SUCCESS || !code) {
		return;
	}
	for (u32 pc = 0; pc < size && !r_cons_is_breaked (core->cons);) {
		const ut64 vaddr = HBC_VADDR_BASE + fi.offset + pc;
		const ut64 from = va? vaddr: (ut64)fi.offset + pc;
		RAnalOp op = { 0 };
		const int len = r_anal_op (core->anal, &op, vaddr, code + pc, R_MIN (size - pc, INT_MAX), R_ARCH_OP_MASK_BASIC);
		if (len < 1 || (u32)len > size - pc) {
			r_anal_op_fini (&op);
			break;
		}
		analysis_xref (core, from, op.ptr, R_ANAL_REF_TYPE_DATA, va);
		if (op.type == R_ANAL_OP_TYPE_CALL || op.type == R_ANAL_OP_TYPE_CCALL) {
			analysis_xref (core, from, op.jump, R_ANAL_REF_TYPE_CALL, va);
		} else if (op.type == R_ANAL_OP_TYPE_JMP || op.type == R_ANAL_OP_TYPE_CJMP) {
			analysis_xref (core, from, op.jump, R_ANAL_REF_TYPE_CODE, va);
		}
		r_anal_op_fini (&op);
		pc += len;
	}
}

#if R2_ABIVERSION >= 212
static const char *function_source_file(RBin *bin, ut32 offset) {
	const RBinAddrline *line = r_bin_addrline_get (bin, HBC_VADDR_BASE + offset);
	return line? r_bin_addrline_str (bin, line->file): NULL;
}

static RAnalFcnOrigin source_origin(const char *file, const char *entry) {
	if (r_str_startswith (file, "node:")) {
		return R_ANAL_FCN_ORIGIN_SYS;
	}
	if (r_str_startswith (file, "hermes:")) {
		return R_ANAL_FCN_ORIGIN_RT;
	}
	const char *package = NULL;
	for (const char *p = file; *p;) {
		const size_t len = strcspn (p, "/\\");
		if (!p[len]) {
			break;
		}
		if (len == 12 && !strncmp (p, "node_modules", len)) {
			package = p + len + 1;
		}
		p += len + 1;
	}
	if (package && *package) {
		return r_str_startswith (package, "metro-runtime/") || r_str_startswith (package, "metro-runtime\\")? R_ANAL_FCN_ORIGIN_RT: R_ANAL_FCN_ORIGIN_LIB;
	}
	if (entry && !strcmp (file, entry) && !r_str_endswith (file, ".bundle.js") && !r_str_endswith (file, ".min.js") &&
		(r_str_endswith (file, ".js") || r_str_endswith (file, ".jsx") || r_str_endswith (file, ".ts") || r_str_endswith (file, ".tsx"))) {
		return R_ANAL_FCN_ORIGIN_APP;
	}
	return R_ANAL_FCN_ORIGIN_UNKNOWN;
}

static void classify_functions(RCore *core, HBC *hbc, bool va) {
	RBinFile *bf = r_bin_cur (core->bin);
	HBCHeader header;
	if (!bf || r_list_empty (core->anal->fcns) || hbc_get_header (hbc, &header).code != RESULT_SUCCESS) {
		return;
	}
	u32 offset;
	const char *entry = hbc_get_function_offset (hbc, header.globalCodeIndex, &offset).code == RESULT_SUCCESS
		? function_source_file (core->bin, offset)
		: NULL;
	for (u32 i = 0; i < header.functionCount; i++) {
		if (hbc_get_function_offset (hbc, i, &offset).code != RESULT_SUCCESS) {
			continue;
		}
		RAnalFunction *f = r_anal_get_function_at (core->anal, (va? HBC_VADDR_BASE: 0) + offset);
		if (!f) {
			continue;
		}
		const char *file = bf->addrline.used? function_source_file (core->bin, offset): NULL;
		if (file && !f->origin) {
			f->origin = source_origin (file, entry);
		}
#if R2_ABIVERSION >= 213
		if (!f->module && !f->object) {
			u32 id;
			char module[32];
			if (hbc_get_metro_module (hbc, i, &id)) {
				snprintf (module, sizeof (module), "metro:%u", id);
				file = module;
			}
			if (R_STR_ISNOTEMPTY (file)) {
				r_anal_function_set_owner (f, file, NULL);
			}
		}
#endif
	}
}
#endif

static void cmd_analyze(RCore *core, HbcContext *ctx, const char *arg) {
	unsigned level = 0;
	while (arg[level] == 'A') {
		level++;
	}
	const char *rest = r_str_trim_head_ro (arg + level);
	if (!strcmp (rest, "?")) {
		r_cons_print (core->cons,
			"Usage: r2hermes-A[AAA]\n"
			" r2hermes-A       Import symbols and entrypoints\n"
			" r2hermes-AA      Also import strings and SLP literal flags/comments/xrefs\n"
			" r2hermes-AAA     Also analyze references in every bytecode function\n"
			" r2hermes-AAAA    Also perform full analysis (aaa)\n"
			"Levels are cumulative; addresses follow io.va.\n");
		return;
	}
	if (level > 4 || *rest) {
		R_LOG_ERROR ("Invalid analysis level. Use r2hermes-A? for help");
		return;
	}
	HBC *hbc = NULL;
	Result res = ensure_hbc_loaded (ctx, core, &hbc);
	if (res.code != RESULT_SUCCESS) {
		R_LOG_ERROR ("%s", safe_errmsg (res.error_message));
		return;
	}
	const ut64 addr = core->addr;
	const bool va = r_config_get_b (core->config, "io.va");
	if (!r_flag_space_push (core->flags, R_FLAGS_FS_SYMBOLS)) {
		return;
	}
	if (!r_core_bin_info (core, R_CORE_BIN_ACC_ENTRIES, NULL, R_MODE_SET, va, NULL, NULL) ||
		r_core_cmd0 (core, ".is*") != 0) {
		R_LOG_ERROR ("Failed to import HBC symbols and entrypoints");
		goto done;
	}
	if (level >= 2) {
		if (!r_core_bin_info (core, R_CORE_BIN_ACC_STRINGS, NULL, R_MODE_SET, va, NULL, NULL)) {
			R_LOG_ERROR ("Failed to import HBC strings");
			goto done;
		}
		res = hbc_literals_scan_code (hbc, NULL);
		if (res.code != RESULT_SUCCESS) {
			R_LOG_ERROR ("Literal scan failed: %s", safe_errmsg (res.error_message));
			goto done;
		}
		r_flag_space_set (core->flags, R_FLAGS_FS_SYMBOLS);
		register_all_artifacts (core, hbc);
	}
	if (level >= 3) {
		const u32 count = hbc_function_count (hbc);
		r_cons_break_push (core->cons, NULL, NULL);
		for (u32 i = 0; i < count && !r_cons_is_breaked (core->cons); i++) {
			analyze_function_refs (core, hbc, i, va);
		}
		const bool interrupted = r_cons_is_breaked (core->cons);
		r_cons_break_pop (core->cons);
		if (interrupted) {
			goto done;
		}
	}
	if (level >= 4) {
		r_core_cmd0 (core, "aaa");
	}
#if R2_ABIVERSION >= 212
	classify_functions (core, hbc, va);
#endif
done:
	r_flag_space_pop (core->flags);
	r_core_seek (core, addr, true);
}

static void cmd_r2hermes(RCore *core, HbcContext *ctx, const char *arg) {
	arg = r_str_trim_head_ro (arg);
	if (*arg == '-') {
		switch (arg[1]) {
		case 'A':
			cmd_analyze (core, ctx, arg + 1);
			break;
		case 'E':
			cmd_list_eval_functions (ctx, core, arg + 2);
			break;
		case 'H':
			cmd_file_info (ctx, core);
			break;
		case 'L':
			cmd_literals (ctx, core, arg + 2);
			break;
		case 'S':
			cmd_sbom (ctx, core, arg + 2);
			break;
		case 'V':
			cmd_version (ctx, core, arg + 2);
			break;
		case '?':
		case 'h':
			r2hermes_help (core);
			break;
		default:
			R_LOG_ERROR ("Invalid argument. See r2hermes-?");
			break;
		}
	} else if (!*arg) {
		r2hermes_help (core);
	} else {
		R_LOG_ERROR ("Invalid argument for r2hermes");
	}
}

static void cmd_pdh(RCore *core, HbcContext *ctx, const char *arg) {
	// PANCAKE all those cmd_* functions taking ctx as first argument.. they should take core first and then ctx.. so swap them all
	switch (*arg) {
	case '\0': /* pd:h */
	case ' ': /* pd:h (with spaces) */
		if (*arg == ' ' && arg[1] != '\0' && !isspace ((unsigned char)arg[1])) {
			R_LOG_ERROR ("Unknown subcommand. Use pd:h? for help");
			break;
		}
		cmd_decompile_current_ex (ctx, core, false);
		break;
	case '*': /* pd:h* [id|a] */
		cmd_decompile_comment_cmds (ctx, core, arg + 1);
		break;
	case 'a': /* pd:ha */
		cmd_decompile_all_ex (ctx, core, false);
		break;
	case 'c': /* pd:hc [id] */
		cmd_decompile_function_ex (ctx, core, arg + 1, false);
		break;
	case 'f': /* pd:hf */
		cmd_list_functions (ctx, core);
		break;
	case 'j': /* pd:hj [id] */
		cmd_json (ctx, core, r_str_trim_head_ro (arg + 1));
		break;
	case 'o': { /* pd:ho [id] or pd:hoa */
		const char *sub = arg + 1;
		if (*sub == 'a') { // "pd:hoa"
			cmd_decompile_all_ex (ctx, core, true);
		} else { // "pd:ho" [id]
			while (*sub && isspace ((unsigned char)*sub)) {
				sub++;
			}
			if (*sub) {
				cmd_decompile_function_ex (ctx, core, sub, true);
			} else {
				cmd_decompile_current_ex (ctx, core, true);
			}
		}
		break;
	}
	case 's': /* pd:hs [id] */
		cmd_source_lines (ctx, core, arg + 1);
		break;
	case '?': /* pd:h? */
		cmd_help (core);
		break;
	default:
		R_LOG_ERROR ("Unknown subcommand. Use pd:h? for help");
		break;
	}
}

/* Main handler for pd:h commands */
static bool cmd_handler(RCorePluginSession *s, const char *input) {
	if (s && s->core && input) {
		HbcContext *ctx = s->data;
		if (!ctx) {
			R_LOG_ERROR ("Missing HBC context, not an hermes bin here?")
		} else if (r_str_startswith (input, "pd:h")) {
			cmd_pdh (s->core, ctx, input + 4);
		} else if (r_str_startswith (input, "r2hermes")) {
			cmd_r2hermes (s->core, ctx, input + 8);
		} else {
			return false;
		}
		return true;
	}
	return false;
}

static bool cb_inline_buffer_literals(void *user, void *data) {
	RCore *core = user;
	RConfigNode *node = data;
	sdb_bool_set (core->bin->sdb, node->name, node->i_value != 0, 0);
	return true;
}

static bool plugin_init(RCorePluginSession *s) {
	RCore *core = s->core;
	RConfig *cfg = core->config;

	HbcContext *ctx = R_NEW0 (HbcContext);
	ctx->core = core;
	s->data = ctx;

#ifdef HBC_CORE_REGISTER_PLUGINS
	/* Register arch, bin and asm plugins when enabled */
	r_arch_plugin_add (core->anal->arch, (RArchPlugin *)&r_arch_plugin_r2hermes);
	r_bin_plugin_add (core->bin, (RBinPlugin *)&r_bin_plugin_r2hermes);
	r_asm_plugin_add (core->rasm, (RAsmPlugin *)&r_asm_plugin_r2hermes);
#endif

	/* Define fix-hbc macro using r2's generic ph and wx commands
	 * 1. Resize file to fileLength+20 (using $ () for nested eval)
	 * 2. Write SHA1 hash of bytes 0 to ($s-20) at offset ($s-20) */
	r_core_cmd0 (core, "'(fix-hbc; ?e Fixing HBC footer hash...; r `?vi $(pv4 @32)+20`; wx `ph sha1 $s-20 @0` @ $s-20)");

	r_config_lock (cfg, false);

	RConfigNode *node = r_config_set (cfg, "r2hermes.pretty_literals", "true");
	if (node) {
		r_config_node_desc (node, "Format literals nicely (objects, arrays, etc)");
	}

	node = r_config_set (cfg, "r2hermes.suppress_comments", "false");
	if (node) {
		r_config_node_desc (node, "Omit comments in decompiled output");
	}

	node = r_config_set (cfg, "r2hermes.show_offsets", "false");
	if (node) {
		r_config_node_desc (node, "Show bytecode offsets for each statement");
	}

	/* Optimization/transformation pass control */
	node = r_config_set (cfg, "r2hermes.skip_pass1", "false");
	if (node) {
		r_config_node_desc (node, "Skip pass 1: metadata collection (closure/generator/async flags)");
	}

	node = r_config_set (cfg, "r2hermes.skip_pass2", "false");
	if (node) {
		r_config_node_desc (node, "Skip pass 2: code transformation to tokens and statements");
	}

	node = r_config_set (cfg, "r2hermes.skip_pass3", "false");
	if (node) {
		r_config_node_desc (node, "Skip pass 3: for-in loop parsing (structural recovery via CFG)");
	}

	node = r_config_set (cfg, "r2hermes.skip_pass4", "false");
	if (node) {
		r_config_node_desc (node, "Skip pass 4: closure variable naming and environment resolution");
	}

	/* Control flow rendering options */
	node = r_config_set (cfg, "r2hermes.force_dispatch", "false");
	if (node) {
		r_config_node_desc (node, "Force switch/case dispatch loop even for linear multi-block functions");
	}

	node = r_config_set (cfg, "r2hermes.inline_closures", "true");
	if (node) {
		r_config_node_desc (node, "Inline closure definitions into parent function (true/false)");
	}

	node = r_config_set (cfg, "r2hermes.inline_threshold", "256");
	if (node) {
		r_config_node_desc (node, "Max bytecode size (bytes) for closure inlining (0=no limit, -1=never inline)");
	}

	node = r_config_set_i (cfg, "r2hermes.inline_depth", 3);
	if (node) {
		r_config_node_desc (node, "Max nested inline depth for closures (0=no limit); bounds module-graph explosion");
	}

	node = r_config_set_i (cfg, "r2hermes.max_ast", 5000);
	if (node) {
		r_config_node_desc (node, "Abort AST build once N statements per function (0=unlimited)");
	}

	node = r_config_set_i (cfg, "r2hermes.max_bytes", 262144);
	if (node) {
		r_config_node_desc (node, "Stop decompilation once total output reaches N bytes (0=unlimited)");
	}

	/* Default off: inlining the SLP literal as a disasm-line comment makes
	 * arch.decode O (n) in literal size. Use r2hermes-L* to inspect literals
	 * without impacting disasm speed. */
	node = r_config_set_b_cb (cfg, "r2hermes.inline_buffer_literals", false, cb_inline_buffer_literals);
	if (node) {
		r_config_node_desc (node, "Inline SLP buffer literals as comments in disasm (slow; default off)");
	}

	r_config_lock (cfg, true);
	return true;
}

static bool plugin_fini(RCorePluginSession *s) {
	HbcContext *ctx = s->data;
	if (ctx) {
		hbc_safe_close (&ctx->hbc);
		R_FREE (ctx->file_path);
		free (ctx);
		s->data = NULL;
	}
	return true;
}

/* Plugin initialization */
RCorePlugin r_core_plugin_r2hermes = {
	.meta = {
		.name = "core_hbc",
		.desc = "Hermes bytecode decompiler plugin",
		.author = "pancake",
		.license = "BSD-3-Clause",
	},
	.call = cmd_handler,
	.init = plugin_init,
	.fini = plugin_fini,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = (void *)&r_core_plugin_r2hermes,
	.version = R2_VERSION,
	.abiversion = R2_ABIVERSION,
	.pkgname = "r2hermes"
};
#endif
